package io.sessionlayer.controlplane.web;

import io.sessionlayer.controlplane.machine.MachineIdentityService;
import io.sessionlayer.controlplane.machine.MachineIdentityService.TokenRequest;
import io.sessionlayer.controlplane.machine.MachineIdentityService.TokenRequestDenied;
import io.sessionlayer.controlplane.machine.MachineTokenProperties;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ProblemDetail;
import org.springframework.stereotype.Component;
import org.springframework.util.MultiValueMap;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import reactor.core.publisher.Mono;

/**
 * The OAuth 2.0 token endpoint (client-credentials grant) and its RFC 8414
 * metadata.
 *
 * <p>
 * A functional endpoint rather than the generated {@code AuthApi} method: the
 * reactive generator binds form fields with {@code @RequestPart}, which only
 * reads multipart bodies, and RFC 6749 needs the raw form anyway - a defined
 * parameter sent twice must be refused, which a per-field binding cannot see.
 * {@code RouterFunctionMapping} is consulted before annotated controllers, so
 * these routes win for their paths.
 */
@Component
public class OAuthTokenEndpoint {

	static final String TOKEN_PATH = "/v1/oauth2/token";
	static final String METADATA_PATH = "/.well-known/oauth-authorization-server";

	private static final Logger LOG = LoggerFactory.getLogger(OAuthTokenEndpoint.class);

	private static final String BASIC_CHALLENGE = "Basic realm=\"sessionlayer\"";
	private static final String INVALID_REQUEST = "invalid_request";
	private static final String INVALID_CLIENT = "invalid_client";
	private static final List<String> DEFINED_PARAMETERS = List.of("grant_type", "client_id", "client_secret",
			"client_assertion_type", "client_assertion", "scope");

	private final MachineIdentityService machineIdentity;
	private final MachineTokenProperties properties;

	public OAuthTokenEndpoint(MachineIdentityService machineIdentity, MachineTokenProperties properties) {
		this.machineIdentity = machineIdentity;
		this.properties = properties;
		if (!properties.hasHttpsIssuer()) {
			LOG.warn(
					"sessionlayer.machine.issuer '{}' is not an https origin: private_key_jwt client authentication"
							+ " is refused and {} is not served until it is set to this Control Plane's https URL",
					properties.getIssuer(), METADATA_PATH);
		}
	}

	public Mono<ServerResponse> token(ServerRequest request) {
		String sourceIp = sourceIp(request);
		MediaType type = request.headers().contentType().orElse(null);
		if (type == null || !MediaType.APPLICATION_FORM_URLENCODED.equalsTypeAndSubtype(type)) {
			return issue(TokenRequest.empty(), sourceIp,
					new TokenRequestDenied(INVALID_REQUEST, "content_type_not_form"));
		}
		return request.formData().flatMap(form -> {
			TokenRequest body = new TokenRequest(single(form, "grant_type"), single(form, "client_id"),
					single(form, "client_assertion_type"), single(form, "client_assertion"),
					single(form, "client_secret"), single(form, "scope"));
			for (String name : DEFINED_PARAMETERS) {
				if (form.getOrDefault(name, List.of()).size() > 1) {
					return issue(body, sourceIp, new TokenRequestDenied(INVALID_REQUEST, "repeated_" + name));
				}
			}
			String authorization = request.headers().firstHeader(HttpHeaders.AUTHORIZATION);
			if (authorization == null) {
				return issue(body, sourceIp, null);
			}
			String[] basic = basicCredentials(authorization);
			if (basic == null) {
				return issue(body, sourceIp, new TokenRequestDenied(INVALID_CLIENT, "authorization_header"));
			}
			// RFC 6749 §2.3: one method per request. A body secret beside Basic is a
			// malformed request; an assertion beside it is RFC 7521 §4.2.1's
			// invalid_client, which the service reports when it sees both.
			if (body.clientSecret() != null) {
				return issue(body, sourceIp, new TokenRequestDenied(INVALID_REQUEST, "client_secret_twice"));
			}
			if (body.clientId() != null && !body.clientId().equals(basic[0])) {
				return issue(body, sourceIp, new TokenRequestDenied(INVALID_CLIENT, "client_id_mismatch"));
			}
			return issue(new TokenRequest(body.grantType(), basic[0], body.clientAssertionType(),
					body.clientAssertion(), basic[1], body.scope()), sourceIp, null);
		});
	}

	public Mono<ServerResponse> metadata(ServerRequest request) {
		if (!properties.hasHttpsIssuer()) {
			ProblemDetail problem = ProblemDetail.forStatus(HttpStatus.NOT_FOUND);
			problem.setDetail("no authorization server metadata: the issuer identifier is not an https URL");
			return ServerResponse.status(HttpStatus.NOT_FOUND).contentType(MediaType.APPLICATION_PROBLEM_JSON)
					.bodyValue(problem);
		}
		Map<String, Object> metadata = new LinkedHashMap<>();
		metadata.put("issuer", properties.getIssuer());
		metadata.put("token_endpoint", properties.getIssuer() + TOKEN_PATH);
		metadata.put("grant_types_supported", List.of("client_credentials"));
		metadata.put("token_endpoint_auth_methods_supported",
				List.of("private_key_jwt", "client_secret_basic", "client_secret_post"));
		metadata.put("token_endpoint_auth_signing_alg_values_supported",
				MachineIdentityService.ASSERTION_SIGNING_ALGORITHMS);
		return ServerResponse.ok().contentType(MediaType.APPLICATION_JSON).bodyValue(metadata);
	}

	private Mono<ServerResponse> issue(TokenRequest body, String sourceIp, TokenRequestDenied refusal) {
		return machineIdentity.issueToken(body, sourceIp, refusal).flatMap(issued -> {
			Map<String, Object> token = new LinkedHashMap<>();
			token.put("access_token", issued.accessToken());
			token.put("token_type", "Bearer");
			token.put("expires_in", issued.expiresInSeconds());
			return noStore(ServerResponse.ok()).contentType(MediaType.APPLICATION_JSON).bodyValue(token);
		}).onErrorResume(TokenRequestDenied.class, OAuthTokenEndpoint::error);
	}

	// RFC 6749 §5.2: the error code only. The specific reason went to the audit
	// stream; telling an unauthenticated caller which check failed would let it
	// probe for client names.
	private static Mono<ServerResponse> error(TokenRequestDenied denied) {
		if (TokenRequestDenied.RATE_LIMITED.equals(denied.error())) {
			ProblemDetail problem = ProblemDetail.forStatus(HttpStatus.TOO_MANY_REQUESTS);
			problem.setDetail("too many token requests from this source; retry later");
			return noStore(ServerResponse.status(HttpStatus.TOO_MANY_REQUESTS))
					.contentType(MediaType.APPLICATION_PROBLEM_JSON).bodyValue(problem);
		}
		boolean clientAuthentication = INVALID_CLIENT.equals(denied.error());
		ServerResponse.BodyBuilder response = noStore(
				ServerResponse.status(clientAuthentication ? HttpStatus.UNAUTHORIZED : HttpStatus.BAD_REQUEST));
		if (clientAuthentication) {
			response.header(HttpHeaders.WWW_AUTHENTICATE, BASIC_CHALLENGE);
		}
		return response.contentType(MediaType.APPLICATION_JSON).bodyValue(Map.of("error", denied.error()));
	}

	private static ServerResponse.BodyBuilder noStore(ServerResponse.BodyBuilder builder) {
		return builder.header(HttpHeaders.CACHE_CONTROL, "no-store").header(HttpHeaders.PRAGMA, "no-cache");
	}

	/** RFC 6749 §3.1: a parameter sent without a value counts as omitted. */
	private static String single(MultiValueMap<String, String> form, String name) {
		String value = form.getFirst(name);
		return value == null || value.isEmpty() ? null : value;
	}

	/**
	 * RFC 6749 §2.3.1: the client id and secret are form-urlencoded before they are
	 * joined and base64-encoded. Null for any header that is not well-formed Basic.
	 */
	private static String[] basicCredentials(String authorization) {
		if (authorization.length() < 6 || !authorization.regionMatches(true, 0, "Basic ", 0, 6)) {
			return null;
		}
		try {
			String decoded = new String(Base64.getDecoder().decode(authorization.substring(6).trim()),
					StandardCharsets.UTF_8);
			int colon = decoded.indexOf(':');
			if (colon <= 0) {
				return null;
			}
			String clientId = URLDecoder.decode(decoded.substring(0, colon), StandardCharsets.UTF_8);
			String secret = URLDecoder.decode(decoded.substring(colon + 1), StandardCharsets.UTF_8);
			return clientId.isEmpty() || secret.isEmpty() ? null : new String[]{clientId, secret};
		} catch (IllegalArgumentException malformed) {
			return null;
		}
	}

	private static String sourceIp(ServerRequest request) {
		return ClientAddresses.sourceIp(request.exchange());
	}
}
