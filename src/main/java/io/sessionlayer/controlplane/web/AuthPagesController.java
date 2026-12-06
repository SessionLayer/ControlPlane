package io.sessionlayer.controlplane.web;

import io.sessionlayer.controlplane.auth.AuthProperties;
import io.sessionlayer.controlplane.auth.RateLimiter;
import io.sessionlayer.controlplane.auth.Secrets;
import io.sessionlayer.controlplane.data.runtime.DeviceFlow;
import io.sessionlayer.controlplane.device.DeviceFlowService;
import io.sessionlayer.controlplane.oidc.IdTokenValidator;
import io.sessionlayer.controlplane.oidc.OidcMetadataService;
import io.sessionlayer.controlplane.oidc.OidcProperties;
import io.sessionlayer.controlplane.oidc.OidcRpService;
import java.net.URI;
import java.time.Duration;
import java.util.Locale;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.http.HttpCookie;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.util.MultiValueMap;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * The browser leg of the device flow (RFC 8628 §3.3): enter the code, sign in
 * at the IdP, then approve or deny on a page that says what is being approved.
 *
 * <p>
 * Nothing on the way approves by itself. A {@code ?user_code=} link only fills
 * in the form; the form only starts a sign-in; the IdP callback only shows the
 * confirmation. The flow is decided by a POST from that page, which must carry
 * the page's single-use token (CSRF) and come from the browser that entered the
 * code (binding cookie). That explicit, informed step is the defence the RFC
 * asks for against a code phished from another user (§5.4): a victim who is
 * sent an attacker's code is shown the SSH client's address and has to choose
 * to approve it.
 */
@RestController
public class AuthPagesController {

	static final String VERIFY_PATH = "/v1/auth/verify";
	static final String CONFIRM_PATH = "/v1/auth/verify/confirm";
	static final String BINDING_COOKIE = "sl_device_verify";

	private static final Pattern CSP_HOST = Pattern.compile("[A-Za-z0-9.-]+|\\[[0-9A-Fa-f:.]+\\]");

	/** As long as the sign-in it binds may stay open at the IdP. */
	private static final Duration BINDING_TTL = Duration.ofMinutes(10);

	private final OidcRpService oidcRpService;
	private final OidcMetadataService metadata;
	private final DeviceFlowService deviceFlowService;
	private final OidcProperties oidcProperties;
	private final RateLimiter rateLimiter;
	private final AuthProperties authProperties;

	public AuthPagesController(OidcRpService oidcRpService, OidcMetadataService metadata,
			DeviceFlowService deviceFlowService, OidcProperties oidcProperties, RateLimiter rateLimiter,
			AuthProperties authProperties) {
		this.oidcRpService = oidcRpService;
		this.metadata = metadata;
		this.deviceFlowService = deviceFlowService;
		this.oidcProperties = oidcProperties;
		this.rateLimiter = rateLimiter;
		this.authProperties = authProperties;
	}

	/** The code form; a {@code user_code} parameter only fills it in. */
	@GetMapping(VERIFY_PATH)
	public Mono<ResponseEntity<String>> verify(@RequestParam(name = "user_code", required = false) String userCode) {
		if (!oidcProperties.isEnabled()) {
			return Mono.just(unavailable());
		}
		return codeForm(HttpStatus.OK.value(), DeviceFlowService.normalizeUserCode(userCode), null);
	}

	@PostMapping(VERIFY_PATH)
	public Mono<ResponseEntity<String>> submitCode(ServerWebExchange exchange) {
		if (!oidcProperties.isEnabled()) {
			return Mono.just(unavailable());
		}
		if (!fromThisOrigin(exchange.getRequest())) {
			return Mono.just(wrongOrigin());
		}
		String browserIp = ClientAddresses.sourceIp(exchange);
		return exchange.getFormData()
				.flatMap(form -> rateLimiter
						.tryAcquire("verify:" + RateLimiter.addressKey(browserIp), authProperties.getCodeEntry())
						.flatMap(allowed -> {
							if (!allowed) {
								return Mono.just(AuthPages.message(HttpStatus.TOO_MANY_REQUESTS.value(), "Slow down",
										"Too many attempts. Please wait and try again."));
							}
							String code = DeviceFlowService.normalizeUserCode(form.getFirst("user_code"));
							if (code == null) {
								return codeForm(HttpStatus.BAD_REQUEST.value(), null,
										"That is not a code from SessionLayer. It has eight letters and digits, like"
												+ " ABCD-EFGH.");
							}
							return deviceFlowService.pendingByUserCode(code)
									.flatMap(flow -> startSignIn(flow, code, browserIp))
									.switchIfEmpty(Mono.defer(() -> codeForm(HttpStatus.BAD_REQUEST.value(), code,
											"That code is invalid or has expired. Check it, or reconnect to get a new one.")));
						}));
	}

	private Mono<ResponseEntity<String>> startSignIn(DeviceFlow flow, String code, String browserIp) {
		// The cookie carries the code too, so the confirmation page can show it
		// without the server keeping it in clear; its hash is all that is stored.
		String binding = Secrets.randomToken(32) + "." + code;
		return oidcRpService.beginLogin("device", flow.id(), browserIp, Secrets.sha256Hex(binding))
				.map(authorizeUrl -> ResponseEntity.status(HttpStatus.SEE_OTHER).location(URI.create(authorizeUrl))
						.header(HttpHeaders.SET_COOKIE, bindingCookie(binding, BINDING_TTL).toString())
						.<String>build());
	}

	@GetMapping("/v1/auth/callback")
	public Mono<ResponseEntity<String>> callback(@RequestParam(name = "code", required = false) String code,
			@RequestParam(name = "state", required = false) String state,
			@RequestParam(name = "error", required = false) String error, ServerWebExchange exchange) {
		if (!oidcProperties.isEnabled()) {
			return Mono.just(unavailable());
		}
		if (error != null) {
			return Mono.just(AuthPages.message(400, "Sign-in failed", "The identity provider returned an error."));
		}
		String browserIp = ClientAddresses.sourceIp(exchange);
		String binding = bindingOf(exchange.getRequest());
		return oidcRpService.handleCallback(code, state, browserIp, binding).flatMap(result -> {
			if ("device".equals(result.purpose()) && result.deviceFlowId() != null) {
				return confirmation(result, binding, browserIp);
			}
			return Mono.just(AuthPages.message(200, "Signed in", "You are signed in as " + result.identity() + "."));
		}).onErrorResume(OidcRpService.BrowserMismatch.class,
				e -> Mono.just(AuthPages.message(400, "Start again in this browser",
						"This sign-in was started in a different browser, or this browser did not keep its cookie."
								+ " Open " + verificationUrl() + " here and enter the code again.")))
				.onErrorResume(IdTokenValidator.InvalidIdToken.class,
						e -> Mono.just(AuthPages.message(400, "Sign-in failed", failureMessage(e))));
	}

	private String failureMessage(IdTokenValidator.InvalidIdToken failure) {
		return switch (failure.reason()) {
			case IdTokenValidator.InvalidIdToken.IDENTITY_CLAIM_MISSING ->
				"Your identity provider did not send the '" + oidcProperties.getIdentityClaim()
						+ "' claim this Control Plane identifies users by. Ask your administrator to release it.";
			case IdTokenValidator.InvalidIdToken.EMAIL_NOT_VERIFIED ->
				"Your identity provider did not confirm that your email address is verified, so it cannot"
						+ " identify you here. Verify the address with your identity provider, or ask your"
						+ " administrator.";
			case IdTokenValidator.InvalidIdToken.IDENTITY_NOT_ACCEPTED ->
				"Your identity provider sent an identity this Control Plane does not accept: it contains a"
						+ " character that could pass for a different address, or a reserved prefix. Ask your"
						+ " administrator.";
			default -> "The sign-in could not be verified.";
		};
	}

	private Mono<ResponseEntity<String>> confirmation(OidcRpService.LoginResult result, String binding,
			String browserIp) {
		return deviceFlowService.pending(result.deviceFlowId())
				.flatMap(flow -> oidcRpService.issueConfirmation(result.loginId())
						.map(token -> confirmPage(result, flow, userCodeOf(binding), browserIp, token)))
				.switchIfEmpty(Mono.fromSupplier(this::expired));
	}

	private ResponseEntity<String> confirmPage(OidcRpService.LoginResult result, DeviceFlow flow, String userCode,
			String browserIp, String token) {
		String sshIp = flow.sourceIp() == null ? "an unknown address" : flow.sourceIp();
		Boolean sameNetwork = DeviceFlowService.sourceContextMatch(browserIp, flow.sourceIp());
		StringBuilder body = new StringBuilder();
		body.append(AuthPages.paragraph("Approve SSH login from " + sshIp + " with code " + userCode + "?"));
		body.append("<p>You are signed in as <strong>").append(AuthPages.escape(result.identity()))
				.append("</strong>. Approving lets that SSH connection log in as you.</p>");
		body.append("<dl><dt>Code</dt><dd><code>").append(AuthPages.escape(userCode))
				.append("</code></dd><dt>Target</dt><dd>").append(AuthPages.escape(targetOf(flow)))
				.append("</dd><dt>SSH connection from</dt><dd>").append(AuthPages.escape(sshIp))
				.append("</dd><dt>This browser</dt><dd>")
				.append(AuthPages.escape(browserIp == null ? "an unknown address" : browserIp)).append("</dd></dl>");
		if (Boolean.FALSE.equals(sameNetwork)) {
			body.append("<p class=\"warn\">The SSH connection does not come from this browser's network.")
					.append(oidcProperties.getDevice().isEnforceSourceMatch()
							? " This Control Plane will refuse to approve it from here."
							: " Approve only if you started it yourself on another machine.")
					.append("</p>");
		}
		body.append(AuthPages.paragraph("Approve only if you started this login and the code matches the one"
				+ " in your own terminal. If someone sent you this code or link, choose Deny."));
		body.append("<form method=\"post\" action=\"").append(CONFIRM_PATH)
				.append("\"><input type=\"hidden\" name=\"login\" value=\"").append(result.loginId())
				.append("\"><input type=\"hidden\" name=\"confirm_token\" value=\"").append(AuthPages.escape(token))
				.append("\"><button type=\"submit\" name=\"decision\" value=\"approve\">Approve</button>")
				.append("<button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button></form>");
		return AuthPages.page(HttpStatus.OK.value(), "Approve SSH login?", body.toString(), null);
	}

	/**
	 * What the SSH connection asked for, as the Gateway parsed it: on a shared NAT
	 * the source address is the user's own, and this is what tells their login from
	 * someone else's. Display-only.
	 */
	static String targetOf(DeviceFlow flow) {
		String login = flow.requestedLogin();
		String node = flow.requestedNode();
		if (login != null && node != null) {
			return "log in as " + login + " on " + node;
		}
		if (login != null) {
			return "log in as " + login + " (node not reported)";
		}
		return "not reported by the Gateway";
	}

	@PostMapping(CONFIRM_PATH)
	public Mono<ResponseEntity<String>> confirm(ServerWebExchange exchange) {
		if (!oidcProperties.isEnabled()) {
			return Mono.just(unavailable());
		}
		if (!fromThisOrigin(exchange.getRequest())) {
			return Mono.just(wrongOrigin());
		}
		String browserIp = ClientAddresses.sourceIp(exchange);
		String binding = bindingOf(exchange.getRequest());
		return exchange.getFormData().flatMap(form -> {
			String decision = form.getFirst("decision");
			if (!"approve".equals(decision) && !"deny".equals(decision)) {
				return Mono.just(AuthPages.message(400, "Choose Approve or Deny", "No decision was sent."));
			}
			return oidcRpService.consumeConfirmation(parseUuid(form), form.getFirst("confirm_token"), binding)
					.flatMap(confirmed -> decide(decision, confirmed, browserIp)
							.switchIfEmpty(Mono.fromSupplier(this::expired)).map(this::forgetBinding))
					.switchIfEmpty(Mono.fromSupplier(() -> AuthPages.message(HttpStatus.FORBIDDEN.value(),
							"Confirmation not accepted",
							"This confirmation is not valid any more, or it was opened in another browser. Nothing"
									+ " was approved. Open " + verificationUrl() + " and enter the code again.")));
		});
	}

	/** The binding is spent with the confirmation; the browser need not keep it. */
	private ResponseEntity<String> forgetBinding(ResponseEntity<String> response) {
		return ResponseEntity.status(response.getStatusCode()).headers(response.getHeaders())
				.header(HttpHeaders.SET_COOKIE, bindingCookie("", Duration.ZERO).toString()).body(response.getBody());
	}

	private Mono<ResponseEntity<String>> decide(String decision, OidcRpService.Confirmation confirmed,
			String browserIp) {
		if ("deny".equals(decision)) {
			return deviceFlowService.deny(confirmed.deviceFlowId(), confirmed.identity(), browserIp)
					.map(flow -> AuthPages.message(200, "Denied",
							"The SSH login was denied. If you did not start it, someone may have tried to get you to"
									+ " approve theirs; tell your administrator."));
		}
		return deviceFlowService.approve(confirmed.deviceFlowId(), confirmed.identity(), browserIp)
				.map(flow -> "authorized".equals(flow.status())
						? AuthPages.message(200, "Approved",
								"You are signed in as " + confirmed.identity()
										+ ". Return to your terminal - it will continue automatically.")
						: AuthPages.message(403, "Not approved",
								"The SSH connection does not come from this browser's network, and this Control"
										+ " Plane only approves from there. Approve from the machine you are"
										+ " connecting from."));
	}

	private Mono<ResponseEntity<String>> codeForm(int status, String prefill, String error) {
		return metadata.discovery().mapNotNull(discovery -> originOf(discovery.authorizationEndpoint()))
				.onErrorResume(unavailable -> Mono.empty()).defaultIfEmpty("").map(idpOrigin -> AuthPages.page(status,
						"Approve an SSH login", codeFormBody(prefill, error), idpOrigin));
	}

	private static String codeFormBody(String prefill, String error) {
		StringBuilder body = new StringBuilder();
		if (error != null) {
			body.append("<p class=\"error\">").append(AuthPages.escape(error)).append("</p>");
		}
		body.append(AuthPages.paragraph(prefill == null
				? "Enter the code your terminal shows."
				: "Check that this is the code your own terminal shows."));
		body.append("<form method=\"post\" action=\"").append(VERIFY_PATH)
				.append("\"><p><label for=\"user_code\">Code</label><br><input id=\"user_code\" name=\"user_code\"")
				.append(" value=\"").append(AuthPages.escape(prefill))
				.append("\" autocomplete=\"off\" autocapitalize=\"characters\" spellcheck=\"false\" maxlength=\"32\"")
				.append(" required autofocus></p><button type=\"submit\">Continue</button></form>");
		body.append(AuthPages.paragraph("Next you sign in with your identity provider, then confirm the login."
				+ " Nothing is approved until you do."));
		return body.toString();
	}

	/**
	 * Fetch Metadata, where the browser sends it, and otherwise {@code Origin}: a
	 * cross-site form submission is refused before anything else. A browser that
	 * sends neither still has to present the page's token on the confirmation POST.
	 */
	private boolean fromThisOrigin(ServerHttpRequest request) {
		String site = request.getHeaders().getFirst("Sec-Fetch-Site");
		if (site != null && !"same-origin".equals(site)) {
			return false;
		}
		String origin = request.getHeaders().getOrigin();
		return origin == null || sameOrigin(origin, oidcProperties.verificationBaseUrl());
	}

	static boolean sameOrigin(String a, String b) {
		try {
			URI x = URI.create(a);
			URI y = URI.create(b);
			return x.getScheme() != null && x.getHost() != null && x.getScheme().equalsIgnoreCase(y.getScheme())
					&& x.getHost().equalsIgnoreCase(y.getHost()) && port(x) == port(y);
		} catch (RuntimeException malformed) {
			return false;
		}
	}

	private static int port(URI uri) {
		if (uri.getPort() != -1) {
			return uri.getPort();
		}
		return "https".equals(uri.getScheme().toLowerCase(Locale.ROOT)) ? 443 : 80;
	}

	/**
	 * The {@code scheme://host[:port]} of the IdP's authorization endpoint, rebuilt
	 * from parsed parts so nothing from the discovery document beyond a host name
	 * reaches the CSP header; {@code null} if it is not an http(s) URL with one.
	 */
	static String originOf(String url) {
		try {
			URI uri = URI.create(url);
			String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
			String host = uri.getHost();
			if (!scheme.equals("https") && !scheme.equals("http") || host == null
					|| !CSP_HOST.matcher(host).matches()) {
				return null;
			}
			return scheme + "://" + host + (uri.getPort() == -1 ? "" : ":" + uri.getPort());
		} catch (RuntimeException malformed) {
			return null;
		}
	}

	private ResponseCookie bindingCookie(String value, Duration maxAge) {
		boolean https = isHttps(oidcProperties.verificationBaseUrl());
		// Lax, not Strict: it has to ride along on the IdP's redirect back to the
		// callback, which is a cross-site top-level navigation. Path=/ because the
		// __Host- prefix requires it (and no Domain), which is what stops a sibling
		// subdomain from planting a cookie of the same name.
		return ResponseCookie.from(bindingCookieName(https), value).httpOnly(true).secure(https).sameSite("Lax")
				.path("/").maxAge(maxAge).build();
	}

	private String bindingOf(ServerHttpRequest request) {
		HttpCookie cookie = request.getCookies()
				.getFirst(bindingCookieName(isHttps(oidcProperties.verificationBaseUrl())));
		return cookie == null || cookie.getValue().isBlank() ? null : cookie.getValue();
	}

	/**
	 * {@code __Host-} needs {@code Secure}, so a plain-http (development) page
	 * keeps the bare name, and with it no protection against a planted cookie.
	 */
	static String bindingCookieName(boolean https) {
		return https ? "__Host-" + BINDING_COOKIE : BINDING_COOKIE;
	}

	static boolean isHttps(String baseUrl) {
		return baseUrl != null && baseUrl.regionMatches(true, 0, "https:", 0, 6);
	}

	/** The code half of a binding the callback has already matched to its hash. */
	private static String userCodeOf(String binding) {
		int dot = binding == null ? -1 : binding.lastIndexOf('.');
		String code = dot < 0 ? null : DeviceFlowService.normalizeUserCode(binding.substring(dot + 1));
		return code == null ? "(not shown)" : code;
	}

	private static UUID parseUuid(MultiValueMap<String, String> form) {
		try {
			String login = form.getFirst("login");
			return login == null ? null : UUID.fromString(login);
		} catch (IllegalArgumentException notAUuid) {
			return null;
		}
	}

	private String verificationUrl() {
		return oidcProperties.verificationBaseUrl() + VERIFY_PATH;
	}

	private ResponseEntity<String> expired() {
		return AuthPages.message(400, "Request expired",
				"This SSH login was already approved or denied, or it expired. Reconnect to get a new code.");
	}

	private static ResponseEntity<String> unavailable() {
		return AuthPages.message(HttpStatus.NOT_FOUND.value(), "Unavailable", "OIDC sign-in is not configured.");
	}

	private ResponseEntity<String> wrongOrigin() {
		return AuthPages.message(HttpStatus.FORBIDDEN.value(), "Open the sign-in page directly",
				"This form was submitted from another site. Open " + verificationUrl() + " yourself and enter the"
						+ " code shown in your terminal.");
	}
}
