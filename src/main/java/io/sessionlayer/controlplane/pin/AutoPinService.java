package io.sessionlayer.controlplane.pin;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.authz.AuditSourceIp;
import io.sessionlayer.controlplane.authz.AuthzProperties;
import io.sessionlayer.controlplane.authz.ConnectDecision;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.data.Uuids;
import io.sessionlayer.controlplane.data.runtime.BreakglassCredentialRepository;
import io.sessionlayer.controlplane.data.runtime.Pin;
import io.sessionlayer.controlplane.data.runtime.PinRepository;
import io.sessionlayer.controlplane.gateway.SingleUseTokens;
import io.sessionlayer.controlplane.grpc.v1.DecisionContext;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;

/**
 * Automatic pinning after an OTP or device-flow login (FR-AUTH-10).
 *
 * <p>
 * A successful ResolveOtp, or a PollDeviceFlow that reports APPROVED, mints a
 * single-use pin token bound to the calling Gateway, the resolved identity and
 * the login's source address. Only its SHA-256 is stored, and it lives 60 s.
 * The first Authorize of the connection presents it beside the fingerprint of a
 * key the client proved it holds. That Authorize consumes the token whatever
 * the decision, and on an ALLOW whose token binding holds, this pins the key:
 * to the decision's identity, its allowed logins, the request's address as a
 * /32 (/64 for IPv6), and the earlier of the grant expiry and
 * {@code sessionlayer.pins.auto-pin-max-ttl}. Nothing the request carries
 * chooses any of those terms.
 *
 * <p>
 * The pin step never changes the decision and never fails it. It runs after the
 * decision's transaction has committed, so a pin can never exist for a decision
 * that rolled back. The pin and its {@code pin.create} record commit together,
 * and a failure there leaves no pin and the ALLOW standing.
 *
 * <p>
 * Three guards keep an automatic pin from changing what a key authenticates as.
 * An admin pin for the same {identity, fingerprint} is left exactly as it is. A
 * fingerprint that has ever been pinned to any other identity, live, revoked or
 * expired, is not pinned at all; that is stricter than ResolvePin, which
 * refuses only an ambiguous match from one source, so an automatic pin never
 * makes a key name two principals, from any address, and never moves a key from
 * one person to another. And a key registered as a break-glass credential is
 * never pinned, as an admin pin of it is not: break-glass requires the key's
 * user verification, which a pinned key would no longer need.
 */
@Service
public class AutoPinService {

	private static final Logger LOG = LoggerFactory.getLogger(AutoPinService.class);

	/** A pin token covers the one Authorize that follows the login. */
	static final Duration TOKEN_TTL = Duration.ofSeconds(60);

	// The pin step runs before the response is sent; it may not hold an ALLOW up.
	private static final Duration PIN_STEP_TIMEOUT = Duration.ofSeconds(5);

	// OpenSSH's SHA-256 fingerprint: "SHA256:" and the unpadded base64 of 32 bytes.
	private static final Pattern FINGERPRINT = Pattern.compile("SHA256:[A-Za-z0-9+/]{43}");

	private static final String ACTION = "pin.create";

	private static final String INSERT_TOKEN = """
			INSERT INTO runtime.pin_token (id, token_hash, gateway_id, identity, source_address, expires_at)
			VALUES (:id, :hash, :gateway, :identity, :source, :expires)""";

	// One statement, so two presentations of one token cannot both find it.
	private static final String CONSUME_TOKEN = """
			DELETE FROM runtime.pin_token WHERE token_hash = :hash
			RETURNING gateway_id, identity, source_address, expires_at""";

	private record BoundToken(UUID gatewayId, String identity, String sourceAddress, Instant expiresAt) {
	}

	private final PinRepository pins;
	private final BreakglassCredentialRepository breakglassCredentials;
	private final IdentityMatching identities;
	private final AuditEventStore audit;
	private final TransactionalOperator tx;
	private final DatabaseClient db;
	private final Duration maxTtl;

	public AutoPinService(PinRepository pins, BreakglassCredentialRepository breakglassCredentials,
			IdentityMatching identities, PinProperties properties, AuthzProperties authz, AuditEventStore audit,
			TransactionalOperator tx, DatabaseClient db) {
		this.pins = pins;
		this.breakglassCredentials = breakglassCredentials;
		this.identities = identities;
		this.audit = audit;
		this.tx = tx;
		this.db = db;
		this.maxTtl = validatedCap(properties.getAutoPinMaxTtl(), authz.getMaxGrantTtl());
	}

	/**
	 * The spelling a token is bound to and a pin stored under: the one Authorize
	 * canonicalizes its identity to (W-132), so all three compare equal.
	 */
	private String canonical(String identity) {
		return identity == null || identity.isBlank() ? null : identities.canonical(identity);
	}

	// Refused rather than clamped: a silently shortened cap would surprise the
	// operator who set it, and a longer one would let a pin outlive the
	// authorization horizon of the login that minted it.
	static Duration validatedCap(Duration cap, Duration maxGrantTtl) {
		if (cap == null || cap.isZero() || cap.isNegative()) {
			throw new IllegalStateException("sessionlayer.pins.auto-pin-max-ttl must be positive, got " + cap);
		}
		if (cap.compareTo(maxGrantTtl) > 0) {
			throw new IllegalStateException("sessionlayer.pins.auto-pin-max-ttl=" + cap
					+ " exceeds sessionlayer.authz.max-grant-ttl=" + maxGrantTtl
					+ ": an automatic pin may not outlive the authorization of the login that minted it");
		}
		return cap;
	}

	/**
	 * Mints the pin token for a login that just resolved. Empty when it cannot be
	 * bound (no authenticated Gateway, identity or usable source address), or when
	 * storing it fails: that login then simply gets no automatic pin.
	 */
	public Mono<String> mint(UUID gatewayId, String identity, String sourceIp) {
		String canonical = canonical(identity);
		InetAddress source = ipLiteral(sourceIp);
		// An identity that cannot name a principal gets no token, so it never reaches
		// the pin step folded into someone else's.
		if (gatewayId == null || canonical == null || source == null || identities.refusal(identity, true) != null) {
			return Mono.empty();
		}
		SingleUseTokens.Minted minted = SingleUseTokens.mint();
		return db.sql(INSERT_TOKEN).bind("id", Uuids.v7()).bind("hash", minted.hash()).bind("gateway", gatewayId)
				.bind("identity", canonical).bind("source", source.getHostAddress())
				.bind("expires", Instant.now().plus(TOKEN_TTL)).fetch().rowsUpdated().thenReturn(minted.raw())
				.onErrorResume(error -> {
					LOG.warn("pin token could not be stored; this login gets no automatic pin: {}", error.toString());
					return Mono.empty();
				});
	}

	/**
	 * The pin step of an Authorize. Consumes {@code rawToken} whatever the
	 * decision, then pins {@code fingerprint} only on an ALLOW whose token binding
	 * holds. Completes empty in every case: the decision is the caller's,
	 * untouched.
	 */
	public Mono<Void> afterDecision(UUID callerGatewayId, String rawToken, String fingerprint, String requestIdentity,
			String requestSourceIp, ConnectDecision decision) {
		boolean tokenPresent = rawToken != null && !rawToken.isBlank();
		boolean fingerprintPresent = fingerprint != null && !fingerprint.isBlank();
		if (!tokenPresent && !fingerprintPresent) {
			return Mono.empty();
		}
		String actor = callerGatewayId == null ? "unknown" : callerGatewayId.toString();
		// A spelling Authorize refuses before folding it (an email that could pass
		// for another, a malformed sa: principal) is recorded as presented, with
		// Authorize's refusal as the reason, and never folded into the principal it
		// imitates. It is never pinned; its token is still spent.
		String refused = requestIdentity == null || requestIdentity.isBlank()
				? null
				: identities.refusal(requestIdentity, true);
		String identity = refused != null ? requestIdentity : canonical(requestIdentity);
		Mono<Void> step;
		if (refused != null) {
			String logged = wellFormedFingerprint(fingerprint) ? fingerprint : null;
			step = (tokenPresent ? consume(rawToken).then() : Mono.<Void>empty())
					.then(refuse(actor, identity, refused, logged));
		} else if (!tokenPresent) {
			step = refuse(actor, identity, "pin_token_missing", null);
		} else {
			step = consume(rawToken).map(Optional::of).defaultIfEmpty(Optional.empty())
					.flatMap(token -> pinIfEntitled(actor, callerGatewayId, token.orElse(null), fingerprint, identity,
							requestSourceIp, decision));
		}
		return step.timeout(PIN_STEP_TIMEOUT).onErrorResume(error -> {
			LOG.error("automatic pin step failed; the decision stands and no pin was created: {}", error.toString());
			Map<String, String> detail = new HashMap<>();
			detail.put("origin", Pin.KIND_AUTO);
			detail.put("reason", "evaluation_error");
			return audit.record(actor, identity, ACTION, "error", null, null, detail).onErrorResume(auditError -> {
				LOG.error("the automatic pin step's failure could not be audited either: {}", auditError.toString());
				return Mono.empty();
			});
		});
	}

	private Mono<BoundToken> consume(String rawToken) {
		return db.sql(CONSUME_TOKEN).bind("hash", SingleUseTokens.hash(rawToken))
				.map(row -> new BoundToken(row.get("gateway_id", UUID.class), row.get("identity", String.class),
						row.get("source_address", String.class), row.get("expires_at", Instant.class)))
				.one();
	}

	private Mono<Void> pinIfEntitled(String actor, UUID callerGatewayId, BoundToken token, String fingerprint,
			String identity, String requestSourceIp, ConnectDecision decision) {
		Instant now = Instant.now();
		String reason = refusal(callerGatewayId, token, fingerprint, identity, requestSourceIp, decision, now);
		if (reason != null) {
			return refuse(actor, identity, reason, wellFormedFingerprint(fingerprint) ? fingerprint : null);
		}
		return pin(actor, fingerprint, decision.signedContext().context(), now);
	}

	private String refusal(UUID callerGatewayId, BoundToken token, String fingerprint, String identity,
			String requestSourceIp, ConnectDecision decision, Instant now) {
		if (token == null) {
			return "pin_token_unknown";
		}
		if (!token.expiresAt().isAfter(now)) {
			return "pin_token_expired";
		}
		if (!Objects.equals(token.gatewayId(), callerGatewayId) || identity == null
				|| !identity.equals(canonical(token.identity()))
				|| !sameAddress(token.sourceAddress(), requestSourceIp)) {
			return "pin_token_mismatch";
		}
		if (!decision.allowed()) {
			return "decision_denied";
		}
		if (!identity.equals(canonical(decision.signedContext().context().getIdentity()))) {
			return "pin_token_mismatch";
		}
		if (!wellFormedFingerprint(fingerprint)) {
			return "fingerprint_malformed";
		}
		return null;
	}

	private Mono<Void> pin(String actor, String fingerprint, DecisionContext context, Instant now) {
		String identity = canonical(context.getIdentity());
		List<String> principals = List.copyOf(context.getAllowedLoginsList());
		InetAddress source = ipLiteral(context.getSourceAddress());
		if (principals.isEmpty() || source == null) {
			return refuse(actor, identity, "decision_incomplete", fingerprint);
		}
		String sourceCidr = sourcePrefix(source);
		Instant grantExpiry = Instant.ofEpochSecond(context.getGrantExpiryEpochSeconds());
		Instant cap = now.plus(maxTtl);
		Instant expiresAt = grantExpiry.isBefore(cap) ? grantExpiry : cap;
		if (!expiresAt.isAfter(now)) {
			return refuse(actor, identity, "grant_expired", fingerprint);
		}
		// Under the key lock, so two logins cannot each see "no other identity" and
		// pin one key to two principals, and a break-glass registration cannot slip
		// in between the check and the pin.
		Mono<Void> body = PinKeyLock.acquire(db, fingerprint)
				.then(Mono.zip(breakglassCredentials.existsByKeyFingerprint(fingerprint),
						pins.findByFingerprint(fingerprint).collectList()))
				.flatMap(found -> {
					// A break-glass key needs user verification; pinned, it would need none.
					if (found.getT1()) {
						return refuse(actor, identity, PinService.REASON_BREAKGLASS_KEY, fingerprint);
					}
					List<Pin> existing = found.getT2();
					boolean pinnedElsewhere = existing.stream()
							.anyMatch(other -> other.active(now) && !identity.equals(canonical(other.identity())));
					if (pinnedElsewhere) {
						return refuse(actor, identity, "fingerprint_pinned_to_other_identity", fingerprint);
					}
					// A key once pinned to someone else stays theirs to automatic pinning, even
					// revoked or expired: a host holding that person's forwarded agent can prove
					// the key on its own connection and finish its own OTP. Only an admin pins it
					// to another identity.
					boolean wasPinnedElsewhere = existing.stream()
							.anyMatch(other -> !identity.equals(canonical(other.identity())));
					if (wasPinnedElsewhere) {
						return refuse(actor, identity, "fingerprint_was_pinned_to_other_identity", fingerprint);
					}
					// Revoked rows are history, never reissued: after any revoke the key gets a new
					// row. An unrevoked auto pin is reissued even once expired; nobody revoked it,
					// and the one-live-row index would refuse a second.
					Optional<Pin> own = existing.stream().filter(candidate -> candidate.revokedAt() == null
							&& identity.equals(canonical(candidate.identity()))).findFirst();
					if (own.isPresent() && !own.get().auto()) {
						return refuse(actor, identity, "admin_pin_exists", fingerprint);
					}
					Pin next = own.map(current -> current.reissued(sourceCidr, principals, expiresAt, Pin.KIND_AUTO))
							.orElseGet(() -> Pin.create(fingerprint, identity, sourceCidr, principals, expiresAt,
									Pin.KIND_AUTO));
					return pins.save(next).flatMap(saved -> {
						Map<String, String> detail = new HashMap<>();
						detail.put("origin", Pin.KIND_AUTO);
						detail.put("pin_id", saved.id().toString());
						detail.put("fingerprint", fingerprint);
						detail.put("source_cidr", sourceCidr);
						detail.put("ttl_seconds", Long.toString(Duration.between(now, expiresAt).toSeconds()));
						detail.put("reissued", Boolean.toString(own.isPresent()));
						return audit.record(actor, identity, ACTION, "success", null, null, detail);
					});
				});
		return tx.transactional(body);
	}

	private Mono<Void> refuse(String actor, String identity, String reason, String fingerprint) {
		LOG.info("automatic pin not created: {}", reason);
		Map<String, String> detail = new HashMap<>();
		detail.put("origin", Pin.KIND_AUTO);
		detail.put("reason", reason);
		if (fingerprint != null) {
			detail.put("fingerprint", fingerprint);
		}
		return audit.record(actor, identity, ACTION, "denied", null, null, detail);
	}

	static boolean wellFormedFingerprint(String fingerprint) {
		if (fingerprint == null || !FINGERPRINT.matcher(fingerprint).matches()) {
			return false;
		}
		String encoded = fingerprint.substring("SHA256:".length());
		try {
			byte[] digest = Base64.getDecoder().decode(encoded + "=");
			// Canonical only: 43 characters carry 258 bits, and the last two must be zero.
			return digest.length == 32 && Base64.getEncoder().withoutPadding().encodeToString(digest).equals(encoded);
		} catch (IllegalArgumentException notBase64) {
			return false;
		}
	}

	/** The pin's source: the address as a /32, or its /64 for IPv6. */
	static String sourcePrefix(InetAddress address) {
		if (address instanceof Inet6Address) {
			byte[] prefix = Arrays.copyOf(address.getAddress(), 16);
			Arrays.fill(prefix, 8, 16, (byte) 0);
			try {
				return InetAddress.getByAddress(prefix).getHostAddress() + "/64";
			} catch (UnknownHostException impossible) {
				throw new IllegalStateException(impossible);
			}
		}
		return address.getHostAddress() + "/32";
	}

	private static boolean sameAddress(String bound, String presented) {
		InetAddress a = ipLiteral(bound);
		InetAddress b = ipLiteral(presented);
		return a != null && a.equals(b);
	}

	// A literal address only - never a name to resolve - and no IPv6 zone.
	static InetAddress ipLiteral(String value) {
		if (value == null || !AuditSourceIp.isCanonicalLiteral(value)) {
			return null;
		}
		try {
			InetAddress address = InetAddress.ofLiteral(value.trim());
			return address instanceof Inet6Address v6 && v6.getScopeId() != 0 ? null : address;
		} catch (IllegalArgumentException notALiteral) {
			return null;
		}
	}
}
