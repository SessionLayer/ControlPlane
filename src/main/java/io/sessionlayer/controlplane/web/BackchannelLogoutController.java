package io.sessionlayer.controlplane.web;

import io.sessionlayer.controlplane.auth.AuthProperties;
import io.sessionlayer.controlplane.auth.ConsumedAssertionStore;
import io.sessionlayer.controlplane.auth.RateLimiter;
import io.sessionlayer.controlplane.auth.Secrets;
import io.sessionlayer.controlplane.oidc.IdTokenValidator;
import io.sessionlayer.controlplane.oidc.IdpJwtDecoder;
import io.sessionlayer.controlplane.oidc.OidcProperties;
import io.sessionlayer.controlplane.pin.PinService;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * OIDC Back-Channel Logout 1.0 receiver: revokes every pin of the identity a
 * logout token names. EXPERIMENTAL in 1.0. Pins are keyed by the configured
 * identity claim, and most IdPs put only {@code sub} and {@code sid} in a
 * logout token, so under the default {@code identity-claim=email} a logout
 * usually names no one this Control Plane knows. The principal is named by the
 * same rule as a sign-in ({@link IdTokenValidator#identityOf}): never by
 * {@code sub}, and an email only when the IdP vouches for it, since revoking
 * pins by an unverified address would let one IdP user revoke another's. A
 * token that names no one that way is answered 400, so the IdP records a failed
 * logout instead of a 200 that revoked nothing. With OIDC off the route is not
 * served (404), as the sign-in pages are not: there is no identity provider to
 * send a logout and no issuer to validate one against.
 */
@RestController
public class BackchannelLogoutController {

	private static final org.slf4j.Logger LOG = org.slf4j.LoggerFactory.getLogger(BackchannelLogoutController.class);

	private static final String LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";
	/**
	 * How long a jti stays spent if a token carries no exp (the decoder requires
	 * one).
	 */
	private static final Duration REPLAY_WINDOW = Duration.ofHours(1);

	private final IdpJwtDecoder idpJwtDecoder;
	private final IdTokenValidator idTokenValidator;
	private final ConsumedAssertionStore consumedAssertions;
	private final OidcProperties oidcProperties;
	private final PinService pinService;
	private final RateLimiter rateLimiter;
	private final AuthProperties authProperties;

	public BackchannelLogoutController(IdpJwtDecoder idpJwtDecoder, IdTokenValidator idTokenValidator,
			ConsumedAssertionStore consumedAssertions, OidcProperties oidcProperties, PinService pinService,
			RateLimiter rateLimiter, AuthProperties authProperties) {
		this.idpJwtDecoder = idpJwtDecoder;
		this.idTokenValidator = idTokenValidator;
		this.consumedAssertions = consumedAssertions;
		this.oidcProperties = oidcProperties;
		this.pinService = pinService;
		this.rateLimiter = rateLimiter;
		this.authProperties = authProperties;
	}

	/**
	 * OIDC Back-Channel Logout 1.0 §2.5: the IdP POSTs {@code logout_token} as an
	 * {@code application/x-www-form-urlencoded} body. It is read from the body: in
	 * WebFlux {@code @RequestParam} binds only the query string, so a
	 * spec-conforming IdP's token never arrived and every logout was a 400.
	 */
	@PostMapping("/v1/auth/backchannel-logout")
	public Mono<ResponseEntity<Object>> logout(ServerWebExchange exchange) {
		if (!oidcProperties.isEnabled()) {
			return Mono.just(notServed());
		}
		return exchange.getFormData().map(form -> Optional.ofNullable(form.getFirst("logout_token")))
				.flatMap(token -> token.filter(t -> !t.isBlank()).map(logoutToken -> logout(logoutToken, exchange))
						.orElseGet(() -> Mono.just(refused())));
	}

	private Mono<ResponseEntity<Object>> logout(String logoutToken, ServerWebExchange exchange) {
		String ip = ClientAddresses.sourceIp(exchange);
		String bucket = "bcl:" + RateLimiter.addressKey(ip);
		return rateLimiter.tryAcquire(bucket, authProperties.getTokenEndpoint()).flatMap(allowed -> {
			if (!allowed) {
				return Mono.just(ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).build());
			}
			// Deferred, so that a decoder which throws instead of signalling still ends
			// in the refusal below rather than in a 500.
			return Mono.defer(() -> idpJwtDecoder.decode(logoutToken)).flatMap(jwt -> {
				if (!isLogoutToken(jwt)) {
					return Mono.just(refused());
				}
				// OIDC BCL 1.0 §2.4: jti is REQUIRED; §2.6: a recently received jti may be
				// refused. Spent once, here, for the token's lifetime: a captured logout
				// token cannot be replayed to revoke pins created after it.
				String jtiHash = Secrets.sha256Hex("backchannel-logout:" + jwt.getIssuer() + ":" + jwt.getId());
				Instant notAfter = jwt.getExpiresAt() == null ? Instant.now().plus(REPLAY_WINDOW) : jwt.getExpiresAt();
				return consumedAssertions.consumeOnce(jtiHash, "backchannel-logout", notAfter).flatMap(fresh -> {
					if (!fresh) {
						LOG.warn("Back-channel logout (experimental) refused, nothing was revoked: the logout token's"
								+ " jti was already used");
						return Mono.just(refused());
					}
					return revoke(jwt);
				});
			}).onErrorResume(e -> {
				LOG.warn("Back-channel logout (experimental) refused, nothing was revoked: the logout token did not"
						+ " validate ({})", e.toString());
				return Mono.just(refused());
			});
		});
	}

	private Mono<ResponseEntity<Object>> revoke(Jwt jwt) {
		String identity;
		try {
			identity = idTokenValidator.identityOf(jwt);
		} catch (IdTokenValidator.InvalidIdToken unnamed) {
			LOG.warn("Back-channel logout (experimental) refused, nothing was revoked: {}", unnamed.getMessage());
			return Mono.just(refused());
		}
		return pinService.revokeForIdentity(identity, "oidc-idp", "backchannel_logout")
				.thenReturn(ResponseEntity.ok().build());
	}

	/**
	 * OIDC BCL 1.0 §2.8: a refused logout is a 400, and a body it carries MUST have
	 * an {@code error} member. The body is this API's usual problem document with
	 * {@code error: invalid_request} added, and never says which check failed.
	 */
	private static ResponseEntity<Object> refused() {
		Map<String, Object> problem = new LinkedHashMap<>();
		problem.put("type", ApiProblemType.MALFORMED.typeUri());
		problem.put("title", ApiProblemType.MALFORMED.title());
		problem.put("status", HttpStatus.BAD_REQUEST.value());
		problem.put("error", "invalid_request");
		return ResponseEntity.badRequest().contentType(MediaType.APPLICATION_PROBLEM_JSON).body(problem);
	}

	private static ResponseEntity<Object> notServed() {
		Map<String, Object> problem = new LinkedHashMap<>();
		problem.put("type", ApiProblemType.NOT_FOUND.typeUri());
		problem.put("title", ApiProblemType.NOT_FOUND.title());
		problem.put("status", HttpStatus.NOT_FOUND.value());
		return ResponseEntity.status(HttpStatus.NOT_FOUND).contentType(MediaType.APPLICATION_PROBLEM_JSON)
				.body(problem);
	}

	// OIDC BCL 1.0 §2.6: an ID token carries a nonce; a logout token MUST NOT, MUST
	// carry the backchannel-logout event, and MUST identify a subject/session.
	private static boolean isLogoutToken(Jwt jwt) {
		if (jwt.getClaimAsString("nonce") != null) {
			return false;
		}
		Object events = jwt.getClaim("events");
		boolean hasLogoutEvent = events instanceof Map<?, ?> map && map.containsKey(LOGOUT_EVENT);
		boolean hasSubjectOrSession = jwt.getSubject() != null || jwt.getClaimAsString("sid") != null;
		boolean hasJti = jwt.getId() != null && !jwt.getId().isBlank();
		return hasLogoutEvent && hasSubjectOrSession && hasJti;
	}
}
