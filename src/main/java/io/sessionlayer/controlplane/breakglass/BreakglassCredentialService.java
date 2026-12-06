package io.sessionlayer.controlplane.breakglass;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.auth.Secrets;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.data.runtime.BreakglassCredential;
import io.sessionlayer.controlplane.data.runtime.BreakglassCredentialRepository;
import io.sessionlayer.controlplane.data.runtime.BreakglassOfflineCode;
import io.sessionlayer.controlplane.data.runtime.BreakglassOfflineCodeRepository;
import io.sessionlayer.controlplane.pin.PinService;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import tools.jackson.databind.JsonNode;

@Service
public class BreakglassCredentialService {

	private final BreakglassCredentialRepository credentials;
	private final BreakglassOfflineCodeRepository codes;
	private final BreakglassProperties properties;
	private final AuditEventStore audit;
	private final IdentityMatching identities;

	public BreakglassCredentialService(BreakglassCredentialRepository credentials,
			BreakglassOfflineCodeRepository codes, BreakglassProperties properties, AuditEventStore audit,
			IdentityMatching identities) {
		this.credentials = credentials;
		this.codes = codes;
		this.properties = properties;
		this.audit = audit;
		this.identities = identities;
	}

	public static final class InvalidBreakglassException extends RuntimeException {
		public InvalidBreakglassException(String message) {
			super(message);
		}
	}

	public record IssuedCodes(List<UUID> ids, List<String> rawCodes, Instant expiresAt) {
	}

	public Mono<BreakglassCredential> register(byte[] skBlob, String rawIdentity, List<String> allowedPrincipals,
			JsonNode nodeSelector, Instant expiresAt, String actor) {
		String identity = identities.canonical(rawIdentity);
		if (identity == null || identity.isBlank()) {
			return Mono.error(new InvalidBreakglassException("identity is required"));
		}
		if (identities.refusal(rawIdentity, true) != null) {
			return Mono.error(new InvalidBreakglassException(PinService.IDENTITY_REFUSED));
		}
		if (allowedPrincipals == null || allowedPrincipals.isEmpty()) {
			return Mono.error(new InvalidBreakglassException("at least one allowed principal is required"));
		}
		SkPublicKey.Parsed parsed;
		try {
			parsed = SkPublicKey.parse(skBlob);
		} catch (RuntimeException malformed) {
			return Mono.error(new InvalidBreakglassException(
					"not a valid " + SkPublicKey.SK_ECDSA + " or " + SkPublicKey.SK_ED25519 + " public key"));
		}
		BreakglassCredential credential = BreakglassCredential.register(parsed.fingerprint(), skBlob,
				parsed.application(), identity, List.copyOf(allowedPrincipals), nodeSelector, expiresAt, actor);
		return credentials.save(credential)
				.flatMap(saved -> audit
						.record(actor, identity, "breakglass.credential.register", "success", null, null,
								Map.of("credential_id", saved.id().toString(), "fingerprint", saved.keyFingerprint()))
						.thenReturn(saved));
	}

	public Mono<Boolean> revoke(UUID credentialId, String actor) {
		Instant now = Instant.now();
		return credentials.findById(credentialId)
				.flatMap(cred -> credentials.save(cred.revoked(now))
						.then(audit.record(actor, cred.identity(), "breakglass.credential.revoke", "success", null,
								null, Map.of("credential_id", credentialId.toString())))
						.thenReturn(true))
				.defaultIfEmpty(false);
	}

	public Flux<BreakglassCredential> list() {
		return credentials.findAll();
	}

	public Mono<IssuedCodes> issueOfflineCodes(String rawIdentity, List<String> allowedPrincipals,
			JsonNode nodeSelector, String sourceCidr, Integer count, Integer ttlSeconds, String actor) {
		String identity = identities.canonical(rawIdentity);
		if (identity == null || identity.isBlank()) {
			return Mono.error(new InvalidBreakglassException("identity is required"));
		}
		if (identities.refusal(rawIdentity, true) != null) {
			return Mono.error(new InvalidBreakglassException(PinService.IDENTITY_REFUSED));
		}
		if (allowedPrincipals == null || allowedPrincipals.isEmpty()) {
			return Mono.error(new InvalidBreakglassException("at least one allowed principal is required"));
		}
		int n = clamp(count == null ? properties.getOfflineCodeCount() : count, 1, 100);
		Duration ttl = ttlSeconds == null ? properties.getOfflineCodeTtl() : Duration.ofSeconds(ttlSeconds);
		Instant expiresAt = Instant.now().plus(ttl);
		List<String> raw = new ArrayList<>(n);
		List<BreakglassOfflineCode> rows = new ArrayList<>(n);
		for (int i = 0; i < n; i++) {
			String code = Secrets.randomBase32(properties.getOfflineCodeEntropyBytes());
			raw.add(code);
			rows.add(BreakglassOfflineCode.issue(Secrets.sha256Hex(code), identity, List.copyOf(allowedPrincipals),
					nodeSelector, sourceCidr, expiresAt, actor));
		}
		return codes.saveAll(rows).map(BreakglassOfflineCode::id).collectList()
				.flatMap(ids -> audit
						.record(actor, identity, "breakglass.offline_code.issue", "success", null, null,
								Map.of("count", Integer.toString(n), "identity", identity))
						.thenReturn(new IssuedCodes(ids, raw, expiresAt)));
	}

	public Flux<BreakglassOfflineCode> listOfflineCodes() {
		return codes.findAll();
	}

	private static int clamp(int value, int min, int max) {
		return Math.max(min, Math.min(max, value));
	}
}
