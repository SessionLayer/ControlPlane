package io.sessionlayer.controlplane.pin;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.authz.AuthzProperties;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.data.runtime.BreakglassCredentialRepository;
import io.sessionlayer.controlplane.data.runtime.Pin;
import io.sessionlayer.controlplane.data.runtime.PinRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

@Service
public class PinService {

	private final PinRepository pins;
	private final AuthzProperties authzProperties;
	private final AuditEventStore audit;
	private final IdentityMatching identities;

	/**
	 * An admin-written identity is held to the rules a sign-in is: an email that
	 * could pass for another, or a malformed {@code sa:} principal, names no one.
	 */
	public static final String IDENTITY_REFUSED = "the identity is not one a principal can have: an email with a"
			+ " character that could pass for another address, or a service account not spelled sa:<name>";

	// One statement over every live pin of the identity: PostgreSQL row-locks each,
	// waits out a reissue in flight and re-checks the row once it commits, so the
	// batch revokes all of them or none. The version moves as save() would move it,
	// so a writer still holding the old version fails rather than overwrites.
	private static final String REVOKE_LIVE = """
			UPDATE runtime.pin SET revoked_at = :now, version = version + 1, updated_at = :now
			WHERE identity = :identity AND revoked_at IS NULL AND expires_at > :now
			RETURNING id, fingerprint""";

	/** Why a pin was refused for a key registered as a break-glass credential. */
	public static final String BREAKGLASS_KEY_REFUSED = "the key is registered as a break-glass credential and"
			+ " cannot be pinned";

	/** The {@code pin.create} refusal reason for a break-glass key. */
	static final String REASON_BREAKGLASS_KEY = "fingerprint_is_breakglass_credential";

	private final DatabaseClient db;
	private final TransactionalOperator tx;
	private final BreakglassCredentialRepository breakglassCredentials;

	public PinService(PinRepository pins, AuthzProperties authzProperties, AuditEventStore audit,
			IdentityMatching identities, DatabaseClient db, TransactionalOperator tx,
			BreakglassCredentialRepository breakglassCredentials) {
		this.pins = pins;
		this.authzProperties = authzProperties;
		this.audit = audit;
		this.identities = identities;
		this.db = db;
		this.tx = tx;
		this.breakglassCredentials = breakglassCredentials;
	}

	public Mono<Pin> create(String fingerprint, String rawIdentity, String sourceCidr, List<String> principals,
			long ttlSeconds, String actor) {
		String identity = identities.canonical(rawIdentity);
		if (fingerprint == null || fingerprint.isBlank() || identity == null || identity.isBlank() || principals == null
				|| principals.isEmpty()) {
			return Mono.error(new IllegalArgumentException("fingerprint, identity and principals are required"));
		}
		if (identities.refusal(rawIdentity, true) != null) {
			return Mono.error(new IllegalArgumentException(IDENTITY_REFUSED));
		}
		long cappedSeconds = Math.min(Math.max(1, ttlSeconds), authzProperties.getMaxGrantTtl().getSeconds());
		Instant expiresAt = Instant.now().plus(Duration.ofSeconds(cappedSeconds));
		// A break-glass key needs user verification to authenticate; pinned, it would
		// authenticate with none. The refusal is audited in the same transaction and
		// answered after it commits.
		Mono<Optional<Pin>> body = PinKeyLock.acquire(db, fingerprint)
				.then(breakglassCredentials.existsByKeyFingerprint(fingerprint)).flatMap(breakglassKey -> {
					if (breakglassKey) {
						return audit
								.record(actor, identity, "pin.create", "denied", null, null, Map.of("origin",
										Pin.KIND_ADMIN, "reason", REASON_BREAKGLASS_KEY, "fingerprint", fingerprint))
								.thenReturn(Optional.<Pin>empty());
					}
					// Only an unrevoked pin is reissued; after a revoke the key gets a new row and
					// the revoked one stays as it was.
					return pins.findUnrevokedByFingerprintAndIdentity(fingerprint, identity)
							// An admin pin replaces whatever was there, an automatic pin included, and
							// from then on automatic pinning leaves it alone.
							.map(existing -> existing.reissued(sourceCidr, principals, expiresAt, Pin.KIND_ADMIN))
							.defaultIfEmpty(Pin.create(fingerprint, identity, sourceCidr, principals, expiresAt))
							.flatMap(pins::save)
							.flatMap(saved -> audit.record(actor, identity, "pin.create", "success", null, null,
									Map.of("origin", Pin.KIND_ADMIN, "pin_id", saved.id().toString(), "fingerprint",
											fingerprint, "ttl_seconds", String.valueOf(cappedSeconds)))
									.thenReturn(Optional.of(saved)));
				});
		return tx.transactional(body).flatMap(created -> created.map(Mono::just)
				.orElseGet(() -> Mono.error(new IllegalArgumentException(BREAKGLASS_KEY_REFUSED))));
	}

	public record Resolved(String identity, List<String> principals) {
	}

	public Mono<Resolved> resolveForSource(String fingerprint, String sourceIp) {
		if (fingerprint == null || fingerprint.isBlank()) {
			return Mono.empty();
		}
		String ip = sourceIp == null ? "" : sourceIp;
		return pins.findActiveByFingerprintForSource(fingerprint, ip).collectList().flatMap(matches -> {
			if (matches.size() != 1) {
				String reason = matches.isEmpty() ? "no_active_pin" : "ambiguous_fingerprint";
				return audit.record("system", null, "pin.resolve", "denied", null, null,
						Map.of("reason", reason, "source_ip", ip)).then(Mono.empty());
			}
			Pin pin = matches.get(0);
			return audit.record(pin.identity(), null, "pin.resolve", "success", null, null, Map.of())
					.thenReturn(new Resolved(pin.identity(), pin.principals()));
		}).onErrorResume(err -> audit.record("system", null, "pin.resolve", "error", null, null,
				Map.of("reason", "evaluation_error", "source_ip", ip)).then(Mono.empty()));
	}

	/**
	 * The unfiltered form is deliberate: a pin authenticates on its own and
	 * outlives the session it was created for, so one nobody has accounted for is
	 * standing access. It discloses nothing new - {@code user:manage}, the
	 * permission gating this read, also MINTS pins.
	 */
	public Flux<Pin> listActive(String rawIdentity) {
		String identity = identities.canonical(rawIdentity);
		Instant now = Instant.now();
		Flux<Pin> matching = (identity == null || identity.isBlank()) ? pins.findAll() : pins.findByIdentity(identity);
		return matching.filter(p -> p.active(now));
	}

	public Mono<Pin> revoke(UUID pinId, String actor, String reason) {
		return pins.findById(pinId).flatMap(pin -> {
			if (pin.revokedAt() != null) {
				return Mono.just(pin);
			}
			return pins.save(pin.revoked(Instant.now()))
					.flatMap(saved -> audit.record(actor, pin.identity(), "pin.revoke", "success", null, null,
							Map.of("pin_id", pinId.toString(), "reason", reason)).thenReturn(saved));
		});
	}

	/**
	 * Revokes every live pin of an identity, atomically: the revocations, one
	 * {@code pin.revoke} audit row per pin (its id and fingerprint) and a summary
	 * row commit together or not at all. A spelling that could pass for another
	 * identity is refused, as on every pin write.
	 *
	 * @return how many pins this call revoked
	 */
	public Mono<Long> revokeForIdentity(String rawIdentity, String actor, String reason) {
		if (identities.refusal(rawIdentity, true) != null) {
			return Mono.error(new IllegalArgumentException(IDENTITY_REFUSED));
		}
		String identity = identities.canonical(rawIdentity);
		Instant now = Instant.now();
		Mono<Long> revoke = db.sql(REVOKE_LIVE).bind("identity", identity).bind("now", now)
				.map((row, meta) -> Map.of("pin_id", String.valueOf(row.get("id", UUID.class)), "fingerprint",
						row.get("fingerprint", String.class), "reason", reason))
				.all().collectList().flatMap(revoked -> {
					List<AuditRecord> records = new ArrayList<>();
					for (Map<String, String> pin : revoked) {
						records.add(AuditRecord.builder(actor, identity, "pin.revoke", "success").detail(pin).build());
					}
					records.add(AuditRecord.builder(actor, identity, "pin.revoke", "success")
							.detail(Map.of("reason", reason, "revoked_count", String.valueOf(revoked.size()))).build());
					return audit.recordAll(records).thenReturn((long) revoked.size());
				});
		return tx.transactional(revoke);
	}
}
