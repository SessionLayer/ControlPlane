package io.sessionlayer.controlplane.agent;

import io.sessionlayer.controlplane.agent.AgentJoinProperties.Oidc;
import io.sessionlayer.controlplane.oidc.IdpWebClient;
import io.sessionlayer.controlplane.oidc.OidcTlsTrust;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.TrustManagerFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

@Component
public class OidcJoinVerifier {

	private static final Logger LOG = LoggerFactory.getLogger(OidcJoinVerifier.class);

	private static final Duration DECODE_TIMEOUT = Duration.ofSeconds(15);

	static final String CA_FILE = "sessionlayer.agent-join.oidc.tls.ca-file";

	/**
	 * What {@link NimbusReactiveJwtDecoder} fails a decode with when it could not
	 * fetch the JWKS: the endpoint refused TLS, could not be reached, or answered
	 * with an error. Its verdict on a token, a bad signature included, is always a
	 * {@link JwtException} instead.
	 */
	static final String KEYS_UNAVAILABLE = "Could not obtain the keys";

	private final AgentJoinProperties properties;
	private final WebClient jwks;
	private final Duration decodeTimeout;
	private final AtomicReference<ReactiveJwtDecoder> delegate = new AtomicReference<>();

	/**
	 * The JWKS is fetched through its own client. With {@code CA_FILE} set it
	 * trusts that bundle alone, and nothing else in the process does.
	 */
	@Autowired
	public OidcJoinVerifier(AgentJoinProperties properties, WebClient.Builder builder) {
		this(properties, builder, DECODE_TIMEOUT);
	}

	/** For tests: a shorter wait for an issuer that never answers. */
	OidcJoinVerifier(AgentJoinProperties properties, WebClient.Builder builder, Duration decodeTimeout) {
		this.properties = properties;
		Oidc oidc = properties.getOidc();
		TrustManagerFactory trust = OidcTlsTrust.forBundle(CA_FILE, oidc.getTls().getCaFile(),
				"sessionlayer.agent-join.oidc.jwks-uri", oidc.getJwksUri());
		this.jwks = IdpWebClient.build(builder, trust);
		this.decodeTimeout = decodeTimeout;
	}

	public Mono<Void> verify(String workloadToken, String nodeName) {
		Oidc oidc = properties.getOidc();
		if (!oidc.isEnabled() || oidc.getIssuer() == null || oidc.getJwksUri() == null || oidc.getAudience() == null) {
			return Mono.error(unauthenticated());
		}
		if (workloadToken == null || workloadToken.isBlank()) {
			return Mono.error(unauthenticated());
		}
		// The issuer could not be asked (its JWKS failed or never answered): the
		// Agent retries. Every verdict on the token stays a refusal.
		return decoder(oidc).decode(workloadToken)
				.timeout(decodeTimeout, Mono.error(() -> issuerUnavailable(oidc, "no answer within " + decodeTimeout)))
				.onErrorMap(OidcJoinVerifier::keysUnavailable, e -> issuerUnavailable(oidc, e))
				.onErrorMap(JwtException.class, e -> unauthenticated()).flatMap(jwt -> {
					String claim = jwt.getClaimAsString(oidc.getNodeClaim());
					if (claim == null || !constantTimeEquals(claim, nodeName)) {
						return Mono.error(unauthenticated());
					}
					return Mono.empty();
				});
	}

	private ReactiveJwtDecoder decoder(Oidc oidc) {
		ReactiveJwtDecoder cached = delegate.get();
		if (cached != null) {
			return cached;
		}
		NimbusReactiveJwtDecoder decoder = NimbusReactiveJwtDecoder.withJwkSetUri(oidc.getJwksUri()).webClient(jwks)
				.jwsAlgorithms(algs -> oidc.getAllowedAlgs().forEach(a -> algs.add(SignatureAlgorithm.from(a))))
				.build();
		decoder.setJwtValidator(jwtValidator(oidc));
		delegate.set(decoder);
		return decoder;
	}

	static OAuth2TokenValidator<Jwt> jwtValidator(Oidc oidc) {
		return new DelegatingOAuth2TokenValidator<>(new JwtTimestampValidator(oidc.getClockSkew()), requireExpiry(),
				new JwtIssuerValidator(oidc.getIssuer()), audience(oidc.getAudience()));
	}

	private static OAuth2TokenValidator<Jwt> requireExpiry() {
		return jwt -> jwt.getExpiresAt() != null
				? OAuth2TokenValidatorResult.success()
				: OAuth2TokenValidatorResult
						.failure(new OAuth2Error("invalid_token", "the workload token must carry exp", null));
	}

	private static OAuth2TokenValidator<Jwt> audience(String audience) {
		return jwt -> {
			var aud = jwt.getAudience();
			return aud != null && aud.contains(audience)
					? OAuth2TokenValidatorResult.success()
					: OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token",
							"the workload token audience must contain " + "the agent-join audience", null));
		};
	}

	private static boolean constantTimeEquals(String a, String b) {
		return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
	}

	private static boolean keysUnavailable(Throwable error) {
		return error instanceof IllegalStateException && KEYS_UNAVAILABLE.equals(error.getMessage());
	}

	private static AgentJoinException issuerUnavailable(Oidc oidc, String why) {
		LOG.warn("Agent join could not fetch the workload issuer's JWKS from {}: {}", oidc.getJwksUri(), why);
		return new AgentJoinException(AgentJoinException.Reason.UNAVAILABLE, "workload issuer unavailable");
	}

	/** The cause stays server-side: the gRPC status carries only the message. */
	private static AgentJoinException issuerUnavailable(Oidc oidc, Throwable cause) {
		Throwable root = cause;
		while (root.getCause() != null && root.getCause() != root) {
			root = root.getCause();
		}
		AgentJoinException unavailable = issuerUnavailable(oidc, root.toString());
		unavailable.initCause(cause);
		return unavailable;
	}

	private static AgentJoinException unauthenticated() {
		return new AgentJoinException(AgentJoinException.Reason.UNAUTHENTICATED, "enrollment refused");
	}
}
