package io.sessionlayer.controlplane.web;

import io.sessionlayer.controlplane.auth.AuthProperties;
import io.sessionlayer.controlplane.auth.RateLimiter;
import io.sessionlayer.controlplane.oidc.IdpJwtDecoder;
import io.sessionlayer.controlplane.oidc.OidcProperties;
import io.sessionlayer.controlplane.pin.PinService;
import java.util.Map;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * OIDC Back-Channel Logout 1.0 receiver: revokes every pin of the identity a
 * logout token names. EXPERIMENTAL in 1.0. Pins are keyed by the configured
 * identity claim, and most IdPs put only {@code sub} and {@code sid} in a
 * logout token, so under the default {@code identity-claim=email} a logout
 * usually names no one this Control Plane knows. It never falls back to
 * {@code sub}, which is a different namespace: a token without the claim is
 * answered 400, so the IdP records a failed logout instead of a 200 that
 * revoked nothing.
 */
@RestController
public class BackchannelLogoutController {

	private static final org.slf4j.Logger LOG = org.slf4j.LoggerFactory.getLogger(BackchannelLogoutController.class);

	private static final String LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";

	private final IdpJwtDecoder idpJwtDecoder;
	private final OidcProperties oidcProperties;
	private final PinService pinService;
	private final RateLimiter rateLimiter;
	private final AuthProperties authProperties;

	public BackchannelLogoutController(IdpJwtDecoder idpJwtDecoder, OidcProperties oidcProperties,
			PinService pinService, RateLimiter rateLimiter, AuthProperties authProperties) {
		this.idpJwtDecoder = idpJwtDecoder;
		this.oidcProperties = oidcProperties;
		this.pinService = pinService;
		this.rateLimiter = rateLimiter;
		this.authProperties = authProperties;
	}

	@PostMapping("/v1/auth/backchannel-logout")
	public Mono<ResponseEntity<Void>> logout(@RequestParam(name = "logout_token", required = false) String logoutToken,
			ServerWebExchange exchange) {
		if (logoutToken == null || logoutToken.isBlank()) {
			return Mono.just(ResponseEntity.badRequest().build());
		}
		String ip = ClientAddresses.sourceIp(exchange);
		String bucket = "bcl:" + RateLimiter.addressKey(ip);
		return rateLimiter.tryAcquire(bucket, authProperties.getTokenEndpoint()).flatMap(allowed -> {
			if (!allowed) {
				return Mono.just(ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS).<Void>build());
			}
			return idpJwtDecoder.decode(logoutToken).flatMap(jwt -> {
				if (!isLogoutToken(jwt)) {
					return Mono.just(ResponseEntity.badRequest().<Void>build());
				}
				String identity = identityOf(jwt);
				if (identity == null) {
					LOG.warn("Back-channel logout (experimental) refused: the logout token has no '{}' claim"
							+ " (sessionlayer.oidc.identity-claim), so it names no pin holder; nothing was revoked",
							oidcProperties.getIdentityClaim());
					return Mono.just(ResponseEntity.badRequest().<Void>build());
				}
				return pinService.revokeForIdentity(identity, "oidc-idp", "backchannel_logout")
						.thenReturn(ResponseEntity.ok().<Void>build());
			}).onErrorResume(e -> Mono.just(ResponseEntity.status(HttpStatus.BAD_REQUEST).build()));
		});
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
		return hasLogoutEvent && hasSubjectOrSession;
	}

	private String identityOf(Jwt jwt) {
		String claimed = jwt.getClaimAsString(oidcProperties.getIdentityClaim());
		return claimed != null && !claimed.isBlank() ? claimed : null;
	}
}
