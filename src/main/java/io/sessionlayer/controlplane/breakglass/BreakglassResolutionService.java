package io.sessionlayer.controlplane.breakglass;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.auth.AuthProperties;
import io.sessionlayer.controlplane.auth.RateLimiter;
import io.sessionlayer.controlplane.auth.Secrets;
import io.sessionlayer.controlplane.data.runtime.BreakglassCredential;
import io.sessionlayer.controlplane.data.runtime.BreakglassCredentialRepository;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

@Service
public class BreakglassResolutionService {

	private static final Logger LOG = LoggerFactory.getLogger(BreakglassResolutionService.class);

	private static final String CONSUME_CODE = """
			UPDATE runtime.breakglass_offline_code SET used = true, used_at = now()
			WHERE code_hash = :hash AND used = false AND revoked_at IS NULL AND expires_at > now()
			  AND (source_cidr IS NULL OR (:sourceIp <> '' AND :sourceIp::inet <<= source_cidr::inet))
			RETURNING identity, allowed_principals, node_selector::text AS node_selector""";

	private final BreakglassCredentialRepository credentials;
	private final BreakglassTokenService tokens;
	private final BreakglassSecurityAlerts alerts;
	private final RateLimiter rateLimiter;
	private final AuthProperties authProperties;
	private final AuditEventStore audit;
	private final DatabaseClient db;
	private final ObjectMapper objectMapper;

	public BreakglassResolutionService(BreakglassCredentialRepository credentials, BreakglassTokenService tokens,
			BreakglassSecurityAlerts alerts, RateLimiter rateLimiter, AuthProperties authProperties,
			AuditEventStore audit, DatabaseClient db, ObjectMapper objectMapper) {
		this.credentials = credentials;
		this.tokens = tokens;
		this.alerts = alerts;
		this.rateLimiter = rateLimiter;
		this.authProperties = authProperties;
		this.audit = audit;
		this.db = db;
		this.objectMapper = objectMapper;
	}

	public record Resolution(String identity, List<String> principals, String token) {
	}

	/** FIDO flag bits of a security-key signature (OpenSSH PROTOCOL.u2f). */
	static final int USER_PRESENT = 0x01;
	static final int USER_VERIFIED = 0x04;

	static final String USER_VERIFICATION_MISSING = "user_verification_missing";
	static final String USER_PRESENCE_MISSING = "user_presence_missing";
	static final String FLAGS_NOT_REPORTED = "flags_not_reported";

	/**
	 * Mints a token only for a registered, usable credential whose signature
	 * asserted both user presence and user verification ({@code skFlags}, as the
	 * Gateway read them from the verified signature; {@code null} when the Gateway
	 * did not report them, which counts as neither). Every refusal answers the
	 * Gateway the same way and writes exactly one audit row, so nothing the Gateway
	 * sees, or what the answer costs, tells a registered key from an unknown one.
	 */
	public Mono<Resolution> resolveKey(byte[] skBlob, Integer skFlags, String sourceIp, UUID nodeId,
			UUID callerGatewayId) {
		String fingerprint;
		try {
			fingerprint = SkPublicKey.parse(skBlob).fingerprint();
		} catch (RuntimeException malformed) {
			return denied("malformed_key", sourceIp);
		}
		Instant now = Instant.now();
		// Branch on whether the lookup found a credential, not on an empty result: a
		// refusal is empty too, and switchIfEmpty would add a second, subject-less row.
		return credentials.findByKeyFingerprint(fingerprint).map(Optional::of).defaultIfEmpty(Optional.empty())
				.flatMap(found -> {
					if (found.isEmpty()) {
						return denied("no_credential", sourceIp);
					}
					BreakglassCredential cred = found.get();
					String refusal = refusal(skFlags);
					if (refusal != null) {
						return unverified(cred, refusal, skFlags, sourceIp, nodeId);
					}
					if (!cred.active(now) || !BreakglassNodeScope.permits(cred.nodeSelector(), nodeId)) {
						return denied("credential_unusable", sourceIp);
					}
					return mint(cred.identity(), cred.allowedPrincipals(), nodeId, sourceIp, callerGatewayId, "fido2");
				});
	}

	public Mono<Resolution> resolveCode(String code, String sourceIp, UUID nodeId, UUID callerGatewayId) {
		String ip = sourceIp == null ? "" : sourceIp;
		return rateLimiter.tryAcquire("breakglass:code:" + RateLimiter.addressKey(ip), authProperties.getOtpVerify())
				.flatMap(allowed -> {
					if (!allowed) {
						return denied("rate_limited", ip);
					}
					String hash = Secrets.sha256Hex(code == null ? "" : code);
					return db.sql(CONSUME_CODE).bind("hash", hash).bind("sourceIp", ip)
							.map((row, meta) -> new ConsumedCode(row.get("identity", String.class),
									listOf(row.get("allowed_principals", String[].class)),
									row.get("node_selector", String.class)))
							.one().map(Optional::of).defaultIfEmpty(Optional.empty()).flatMap(found -> {
								if (found.isEmpty()) {
									return denied("invalid_or_used", ip);
								}
								ConsumedCode consumed = found.get();
								// The code is spent (atomic); a wrong node scope now fails closed but the
								// single-use code is not reusable - an emergency operator targets the node.
								if (!BreakglassNodeScope.permits(parse(consumed.nodeSelector()), nodeId)) {
									return denied("node_scope", ip);
								}
								return mint(consumed.identity(), consumed.principals(), nodeId, ip, callerGatewayId,
										"offline_code");
							}).onErrorResume(err -> denied("evaluation_error", ip));
				});
	}

	private record ConsumedCode(String identity, List<String> principals, String nodeSelector) {
	}

	private Mono<Resolution> mint(String identity, List<String> principals, UUID nodeId, String sourceIp,
			UUID callerGatewayId, String method) {
		String source = (sourceIp == null || sourceIp.isBlank()) ? null : sourceIp;
		// Fire the high-priority alert AT AUTHENTICATION so a break-glass use always
		// alerts even if no session follows; the activation at Authorize is
		// the durable review record and does not re-alert.
		return tokens.mint(callerGatewayId, identity, nodeId, principals, source)
				.flatMap(token -> alerts.authenticated(identity, nodeId, source, method)
						.then(audit.record(identity, null, "breakglass.resolve", "success", null, nodeId,
								Map.of("method", method, "gateway_id", String.valueOf(callerGatewayId))))
						.thenReturn(new Resolution(identity, principals == null ? List.of() : principals, token)));
	}

	/**
	 * Why a signature cannot authenticate break-glass, or {@code null} if it can.
	 * {@code null} flags (a Gateway that does not report them) is its own reason:
	 * it says nothing about the authenticator. Otherwise user verification is named
	 * first: a stolen authenticator lacks its PIN.
	 */
	static String refusal(Integer skFlags) {
		if (skFlags == null) {
			return FLAGS_NOT_REPORTED;
		}
		int flags = skFlags;
		if ((flags & USER_VERIFIED) == 0) {
			return USER_VERIFICATION_MISSING;
		}
		if ((flags & USER_PRESENT) == 0) {
			return USER_PRESENCE_MISSING;
		}
		return null;
	}

	// A registered key that signed without its PIN or its touch, checked before
	// whether the credential is still usable: a revoked key used this way is the
	// same signal. Refused like everything else, but audited against the
	// credential and its identity, and alerted on. A Gateway that does not report
	// the flags is a version problem, not a stolen key: audited and logged, never
	// paged.
	private Mono<Resolution> unverified(BreakglassCredential cred, String reason, Integer skFlags, String sourceIp,
			UUID nodeId) {
		Map<String, String> detail = new LinkedHashMap<>();
		detail.put("reason", reason);
		detail.put("credential_id", cred.id().toString());
		detail.put("sk_flags", skFlags == null ? "absent" : String.format("0x%02x", skFlags));
		detail.put("source_ip", sourceIp == null ? "" : sourceIp);
		Mono<Void> signal;
		if (FLAGS_NOT_REPORTED.equals(reason)) {
			signal = Mono.fromRunnable(() -> logFlagsNotReported(cred));
		} else {
			signal = alerts.unverified(cred.identity(), reason);
		}
		return signal
				.then(audit.record("system", cred.identity(), "breakglass.resolve", "denied", null, nodeId, detail))
				.then(Mono.empty());
	}

	private static void logFlagsNotReported(BreakglassCredential cred) {
		LOG.warn("break-glass key {} refused: the Gateway did not report sk_flags; upgrade it", cred.id());
	}

	private Mono<Resolution> denied(String reason, String sourceIp) {
		return audit.record("system", null, "breakglass.resolve", "denied", null, null,
				Map.of("reason", reason, "source_ip", sourceIp == null ? "" : sourceIp)).then(Mono.empty());
	}

	private JsonNode parse(String json) {
		if (json == null || json.isBlank()) {
			return null;
		}
		try {
			return objectMapper.readTree(json);
		} catch (RuntimeException malformed) {
			LOG.warn("break-glass code node_selector unparseable, failing closed (permits nothing)");
			return objectMapper.createObjectNode().set("node_ids", objectMapper.createArrayNode());
		}
	}

	private static List<String> listOf(String[] arr) {
		return arr == null ? List.of() : List.of(arr);
	}
}
