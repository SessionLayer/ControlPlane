package io.sessionlayer.controlplane.machine;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.auth.AuthProperties;
import io.sessionlayer.controlplane.auth.ConsumedAssertionStore;
import io.sessionlayer.controlplane.auth.RateLimiter;
import io.sessionlayer.controlplane.auth.Secrets;
import io.sessionlayer.controlplane.authz.AuditSourceIp;
import io.sessionlayer.controlplane.data.config.ServiceAccount;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.data.runtime.ServiceAccountCredential;
import io.sessionlayer.controlplane.data.runtime.ServiceAccountCredentialRepository;
import io.sessionlayer.controlplane.web.ApiProblemException;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

@Service
public class MachineIdentityService {

	private static final Logger LOG = LoggerFactory.getLogger(MachineIdentityService.class);
	private static final String CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
	private static final String INVALID_CLIENT = "invalid_client";
	private static final String INVALID_REQUEST = "invalid_request";
	private static final String UNAUTHENTICATED = "unauthenticated";
	private static final String CLIENT_SECRET = "client_secret";

	static final Duration CLIENT_SECRET_DEFAULT_TTL = Duration.ofDays(90);
	static final Duration KEY_DEFAULT_TTL = Duration.ofDays(365);
	static final Duration MAX_CREDENTIAL_TTL = Duration.ofDays(365);
	/** How far ahead a credential is flagged for rotation. */
	public static final Duration EXPIRY_WARNING = Duration.ofDays(14);

	private final ServiceAccountRepository serviceAccounts;
	private final ServiceAccountCredentialRepository credentials;
	private final MachineTokenSigner signer;
	private final MachineTokenProperties properties;
	private final ConsumedAssertionStore consumedAssertions;
	private final RateLimiter rateLimiter;
	private final AuthProperties authProperties;
	private final AuditEventStore audit;

	public MachineIdentityService(ServiceAccountRepository serviceAccounts,
			ServiceAccountCredentialRepository credentials, MachineTokenSigner signer,
			MachineTokenProperties properties, ConsumedAssertionStore consumedAssertions, RateLimiter rateLimiter,
			AuthProperties authProperties, AuditEventStore audit) {
		this.serviceAccounts = serviceAccounts;
		this.credentials = credentials;
		this.signer = signer;
		this.properties = properties;
		this.consumedAssertions = consumedAssertions;
		this.rateLimiter = rateLimiter;
		this.authProperties = authProperties;
		this.audit = audit;
	}

	public record TokenRequest(String grantType, String clientId, String clientAssertionType, String clientAssertion,
			String clientSecret, String scope) {

		/** A request with no parameters, for refusals found before the body is read. */
		public static TokenRequest empty() {
			return new TokenRequest(null, null, null, null, null, null);
		}
	}

	/** The JWS algorithms a private_key_jwt assertion may be signed with. */
	public static final List<String> ASSERTION_SIGNING_ALGORITHMS = ClientAssertions.SIGNING_ALGORITHMS;

	public record IssuedToken(String accessToken, long expiresInSeconds) {
	}

	public record IssuedCredential(ServiceAccountCredential credential, String clientSecret) {
	}

	/**
	 * A refused token request. {@link #error()} is the RFC 6749 §5.2 code the
	 * client sees (or {@code rate_limited}); the message is the specific reason,
	 * which goes to the audit stream and never to the client, so a refusal cannot
	 * be used to probe which check failed.
	 */
	public static final class TokenRequestDenied extends RuntimeException {

		public static final String RATE_LIMITED = "rate_limited";

		private final String error;

		public TokenRequestDenied(String error, String reason) {
			super(reason);
			this.error = error;
		}

		public TokenRequestDenied(String error) {
			this(error, error);
		}

		public String error() {
			return error;
		}
	}

	/**
	 * Issues a credential that expires unless {@code nonExpiring} says otherwise
	 * (FR-AUTH-12): a client_secret lives 90 days by default and at most 365, and
	 * never forever; a private_key_jwt credential lives 365 days by default and at
	 * most 365, or forever only on an explicit, audited request.
	 */
	public Mono<IssuedCredential> issueCredential(UUID serviceAccountId, String credentialType, String publicKeyPem,
			String jwksUri, Long ttlSeconds, boolean nonExpiring, String actor) {
		Duration lifetime;
		try {
			lifetime = credentialLifetime(credentialType, ttlSeconds, nonExpiring);
		} catch (ApiProblemException invalid) {
			return Mono.error(invalid);
		}
		return serviceAccounts.findById(serviceAccountId)
				.switchIfEmpty(Mono.error(ApiProblemException.notFound("service account", serviceAccountId)))
				.flatMap(sa -> buildCredential(sa, credentialType, publicKeyPem, jwksUri, lifetime))
				.flatMap(pending -> credentials.save(pending.credential())
						.flatMap(saved -> audit
								.record(actor, pending.credential().serviceAccountName(), "machine.credential.issue",
										"success", null, null, issueDetail(saved))
								.thenReturn(new IssuedCredential(saved, pending.clientSecret()))));
	}

	/** Every credential of a service account, revoked and expired ones included. */
	public Flux<ServiceAccountCredential> listCredentials(UUID serviceAccountId) {
		return serviceAccounts.findById(serviceAccountId)
				.switchIfEmpty(Mono.error(ApiProblemException.notFound("service account", serviceAccountId)))
				.flatMapMany(sa -> credentials.findByServiceAccountId(sa.id()))
				.sort(java.util.Comparator.comparing(ServiceAccountCredential::issuedAt));
	}

	/**
	 * The rotation signal: active and still authenticating, but for less than
	 * {@link #EXPIRY_WARNING} more.
	 */
	public static boolean expiringSoon(ServiceAccountCredential credential, Instant now) {
		return credential.usable(now) && credential.notAfter() != null
				&& !credential.notAfter().isAfter(now.plus(EXPIRY_WARNING));
	}

	/**
	 * Active credentials that stop authenticating within {@link #EXPIRY_WARNING}.
	 */
	public Mono<Long> countExpiringSoon(Instant now) {
		return credentials.countExpiringBetween(now, now.plus(EXPIRY_WARNING));
	}

	// Null means non-expiring. ApiProblemException.validation is a 422.
	static Duration credentialLifetime(String credentialType, Long ttlSeconds, boolean nonExpiring) {
		if (ttlSeconds != null && (ttlSeconds < 1 || ttlSeconds > MAX_CREDENTIAL_TTL.toSeconds())) {
			throw ApiProblemException
					.validation("ttlSeconds must be between 1 and " + MAX_CREDENTIAL_TTL.toSeconds() + " (365 days)");
		}
		if (nonExpiring && ttlSeconds != null) {
			throw ApiProblemException.validation("nonExpiring and ttlSeconds cannot be combined");
		}
		if (CLIENT_SECRET.equals(credentialType)) {
			if (nonExpiring) {
				throw ApiProblemException.validation("a client_secret always expires; nonExpiring is not allowed");
			}
			return ttlSeconds == null ? CLIENT_SECRET_DEFAULT_TTL : Duration.ofSeconds(ttlSeconds);
		}
		if (nonExpiring) {
			return null;
		}
		return ttlSeconds == null ? KEY_DEFAULT_TTL : Duration.ofSeconds(ttlSeconds);
	}

	private static Map<String, String> issueDetail(ServiceAccountCredential saved) {
		Map<String, String> detail = new java.util.LinkedHashMap<>();
		detail.put("credential_id", saved.id().toString());
		detail.put("type", saved.credentialType());
		detail.put("not_after", saved.notAfter() == null ? "never" : saved.notAfter().toString());
		detail.put("non_expiring", Boolean.toString(saved.notAfter() == null));
		return detail;
	}

	private Mono<IssuedCredential> buildCredential(ServiceAccount sa, String credentialType, String publicKeyPem,
			String jwksUri, Duration lifetime) {
		Instant now = Instant.now();
		Instant notAfter = lifetime == null ? null : now.plus(lifetime);
		return Mono.fromCallable(() -> {
			String secretHash;
			String fingerprint;
			String clientSecret = null;
			switch (credentialType) {
				case "private_key_jwt" -> {
					if (publicKeyPem == null || publicKeyPem.isBlank()) {
						if (jwksUri == null || jwksUri.isBlank()) {
							throw new IllegalArgumentException("private_key_jwt requires publicKeyPem or jwksUri");
						}
						secretHash = "jwks:" + jwksUri;
						fingerprint = null;
					} else {
						byte[] der = decodePublicKeyDer(publicKeyPem);
						secretHash = Base64.getEncoder().encodeToString(der); // public material (no 'BEGIN'/'PRIVATE
																				// KEY')
						fingerprint = Secrets.sha256Hex(secretHash);
					}
				}
				case "client_secret" -> {
					clientSecret = Secrets.randomToken(24);
					secretHash = Secrets.sha256Hex(clientSecret);
					fingerprint = null;
				}
				default -> throw new IllegalArgumentException("unknown credential type: " + credentialType);
			}
			ServiceAccountCredential credential = ServiceAccountCredential.create(sa.id(), sa.name(), credentialType,
					secretHash, fingerprint, now, notAfter);
			return new IssuedCredential(credential, clientSecret);
		}).subscribeOn(Schedulers.boundedElastic());
	}

	public Mono<ServiceAccountCredential> revokeCredential(UUID serviceAccountId, UUID credentialId, String actor) {
		return credentials.findById(credentialId).filter(c -> c.serviceAccountId().equals(serviceAccountId))
				.flatMap(credential -> {
					if ("revoked".equals(credential.status())) {
						return Mono.just(credential);
					}
					return credentials.save(credential.revoked("admin_revocation", actor, Instant.now()))
							.flatMap(saved -> audit
									.record(actor, credential.serviceAccountName(), "machine.credential.revoke",
											"success", null, null, Map.of("credential_id", credentialId.toString()))
									.thenReturn(saved));
				});
	}

	/**
	 * Issues a token for a client-credentials request whose client authentication
	 * the caller has already unpacked: an assertion, or a client id and secret
	 * (from HTTP Basic or the body). Blank values count as absent (RFC 6749 §3.1).
	 */
	public Mono<IssuedToken> issueToken(TokenRequest request, String sourceIp) {
		return issueToken(request, sourceIp, null);
	}

	/**
	 * As {@link #issueToken(TokenRequest, String)}, for a request the protocol
	 * layer has already found invalid ({@code refusal} non-null): it is rate
	 * limited and audited exactly like any other refused request.
	 */
	public Mono<IssuedToken> issueToken(TokenRequest request, String sourceIp, TokenRequestDenied refusal) {
		// Bucket on the non-forgeable source IP, never the attacker-supplied client_id
		// (which would give a fresh unthrottled bucket per request).
		String bucketKey = blank(sourceIp) ? "no-source" : RateLimiter.addressKey(sourceIp);
		return rateLimiter.tryAcquire("token:" + bucketKey, authProperties.getTokenEndpoint()).flatMap(allowed -> {
			if (!allowed) {
				return Mono.<IssuedToken>error(new TokenRequestDenied(TokenRequestDenied.RATE_LIMITED));
			}
			if (refusal != null) {
				return Mono.<IssuedToken>error(refusal);
			}
			if (blank(request.grantType())) {
				return Mono.<IssuedToken>error(new TokenRequestDenied(INVALID_REQUEST, "grant_type_missing"));
			}
			if (!"client_credentials".equals(request.grantType())) {
				return Mono.<IssuedToken>error(new TokenRequestDenied("unsupported_grant_type"));
			}
			// No scope is defined, so a token for a requested one would carry a
			// different scope than asked for (RFC 6749 §3.3); refusing says so plainly.
			if (!blank(request.scope())) {
				return Mono.<IssuedToken>error(new TokenRequestDenied("invalid_scope"));
			}
			return authenticate(request).flatMap(account -> mint(account, sourceIp));
		}).onErrorResume(TokenRequestDenied.class, denied -> denied(request, sourceIp, denied));
	}

	private Mono<IssuedToken> denied(TokenRequest request, String sourceIp, TokenRequestDenied refusal) {
		return auditDenied(request, sourceIp, refusal.getMessage()).then(Mono.error(refusal));
	}

	// The actor is never the presented client_id: an unauthenticated caller chooses
	// it, and a denied event must not be attributable to a client it names.
	//
	// A refusal that cannot be audited is not answered as an ordinary refusal: the
	// write failure propagates, as it does on the success path and for a denied
	// oidc.login, so the caller gets an error and the audit gap is visible. Nothing
	// is issued either way. Swallowing it hid every lost denial record, which is
	// exactly the trail a credential-guessing run leaves.
	private Mono<Void> auditDenied(TokenRequest request, String sourceIp, String reason) {
		Map<String, String> detail = new java.util.LinkedHashMap<>();
		detail.put("reason", reason);
		detail.put("source_ip", sourceIp == null ? "" : sourceIp);
		if (!blank(request.clientId())) {
			detail.put("claimed_client_id", request.clientId());
		}
		return audit
				.record(AuditRecord.builder(UNAUTHENTICATED, null, "machine.token.issue", "denied").detail(detail)
						.sourceIp(auditableIp(sourceIp)).build())
				.doOnError(failure -> LOG
						.error("machine.token.issue denial ({}) could not be audited; failing the request instead of "
								+ "answering an unaudited refusal: {}", reason, failure.toString()));
	}

	private Mono<ServiceAccount> authenticate(TokenRequest request) {
		boolean assertion = !blank(request.clientAssertion()) || !blank(request.clientAssertionType());
		boolean secret = !blank(request.clientSecret());
		if (assertion && secret) {
			// RFC 7521 §4.2.1: more than one mechanism alongside an assertion.
			return Mono.error(new TokenRequestDenied(INVALID_CLIENT, "multiple_client_authentication"));
		}
		if (assertion) {
			return authenticatePrivateKeyJwt(request);
		}
		if (secret) {
			if (blank(request.clientId())) {
				return Mono.error(new TokenRequestDenied(INVALID_REQUEST, "client_id_missing"));
			}
			return authenticateClientSecret(request);
		}
		return Mono.error(new TokenRequestDenied(INVALID_CLIENT, "no_client_authentication"));
	}

	private Mono<ServiceAccount> authenticatePrivateKeyJwt(TokenRequest request) {
		if (!properties.hasHttpsIssuer()) {
			return Mono.error(new TokenRequestDenied(INVALID_CLIENT, "private_key_jwt_needs_https_issuer"));
		}
		if (!CLIENT_ASSERTION_TYPE.equals(request.clientAssertionType()) || blank(request.clientAssertion())) {
			return Mono.error(new TokenRequestDenied(INVALID_CLIENT, "assertion_type"));
		}
		ClientAssertions.Claims claims = ClientAssertions.parseUnverified(request.clientAssertion());
		Instant now = Instant.now();
		if (claims == null || claims.subject() == null || claims.jti() == null || claims.expiresAt() == null
		// RFC 7523 §3: iss MUST equal sub (both the client id). RFC 10070: aud is
		// this server's issuer identifier as the SOLE value.
				|| !claims.subject().equals(claims.issuer())
				|| !claims.audience().equals(List.of(properties.getIssuer())) || !claims.expiresAt().isAfter(now)
				|| claims.expiresAt().isAfter(now.plus(properties.getMaxAssertionAge()))) {
			return Mono.error(new TokenRequestDenied(INVALID_CLIENT, "assertion_claims"));
		}
		// RFC 7521 §4.2: a client_id that names another client than the assertion.
		if (!blank(request.clientId()) && !request.clientId().equals(claims.subject())) {
			return Mono.error(new TokenRequestDenied(INVALID_CLIENT, "client_id_mismatch"));
		}
		return serviceAccounts.findByName(claims.subject())
				.flatMap(sa -> credentials.findByServiceAccountIdAndStatus(sa.id(), "active")
						.filter(c -> "private_key_jwt".equals(c.credentialType()) && c.usable(now))
						.filterWhen(c -> verifyAssertion(request.clientAssertion(), c)).next()
						.flatMap(matched -> consumedAssertions
								.consumeOnce(Secrets.sha256Hex(claims.jti()), claims.subject(), claims.expiresAt())
								.flatMap(fresh -> fresh
										? Mono.just(sa)
										: Mono.error(new TokenRequestDenied(INVALID_CLIENT, "assertion_replayed")))))
				.switchIfEmpty(Mono.error(new TokenRequestDenied(INVALID_CLIENT, "assertion_unverified")));
	}

	private Mono<Boolean> verifyAssertion(String assertion, ServiceAccountCredential credential) {
		return Mono.fromCallable(() -> {
			try {
				PublicKey key = decodePublicKey(Base64.getDecoder().decode(credential.secretHash()));
				return ClientAssertions.verify(assertion, key);
			} catch (Exception e) {
				return false;
			}
		}).subscribeOn(Schedulers.boundedElastic());
	}

	private Mono<ServiceAccount> authenticateClientSecret(TokenRequest request) {
		Instant now = Instant.now();
		String hash = Secrets.sha256Hex(request.clientSecret());
		return credentials.findBySecretHashAndStatus(hash, "active")
				.filter(c -> "client_secret".equals(c.credentialType()) && c.usable(now)
						&& c.serviceAccountName().equals(request.clientId()))
				.flatMap(c -> serviceAccounts.findById(c.serviceAccountId()))
				.switchIfEmpty(Mono.error(new TokenRequestDenied(INVALID_CLIENT, "client_secret_unverified")));
	}

	private Mono<IssuedToken> mint(ServiceAccount serviceAccount, String sourceIp) {
		long ttl = properties.getTokenTtl().getSeconds();
		return Mono
				.fromCallable(
						() -> signer.mint(serviceAccount.name(), List.of()))
				.subscribeOn(Schedulers.boundedElastic())
				.flatMap(token -> audit
						.record(AuditRecord.builder(serviceAccount.name(), null, "machine.token.issue", "success")
								.detail(Map.of("service_account", serviceAccount.name()))
								.sourceIp(auditableIp(sourceIp)).build())
						.thenReturn(new IssuedToken(token, ttl)));
	}

	private static String auditableIp(String sourceIp) {
		return AuditSourceIp.isCanonicalLiteral(sourceIp) ? sourceIp : null;
	}

	private static byte[] decodePublicKeyDer(String pem) {
		String base64 = pem.replaceAll("-----BEGIN [^-]+-----", "").replaceAll("-----END [^-]+-----", "")
				.replaceAll("\\s", "");
		byte[] der = Base64.getDecoder().decode(base64);
		decodePublicKey(der); // validate parseability early
		return der;
	}

	private static PublicKey decodePublicKey(byte[] der) {
		for (String algorithm : List.of("RSA", "EC")) {
			try {
				return java.security.KeyFactory.getInstance(algorithm).generatePublic(new X509EncodedKeySpec(der));
			} catch (Exception ignored) {
				// try the next algorithm
			}
		}
		throw new IllegalArgumentException("unsupported public key");
	}

	private static boolean blank(String value) {
		return value == null || value.isBlank();
	}
}
