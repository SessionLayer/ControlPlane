package io.sessionlayer.controlplane.device;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.auth.AuthProperties;
import io.sessionlayer.controlplane.auth.RateLimiter;
import io.sessionlayer.controlplane.auth.Secrets;
import io.sessionlayer.controlplane.authz.AuditSourceIp;
import io.sessionlayer.controlplane.authz.Cidrs;
import io.sessionlayer.controlplane.data.runtime.DeviceFlow;
import io.sessionlayer.controlplane.data.runtime.DeviceFlowRepository;
import io.sessionlayer.controlplane.oidc.OidcProperties;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Service
public class DeviceFlowService {

	static final int MAX_DISPLAY_BYTES = 255;

	private final DeviceFlowRepository deviceFlows;
	private final OidcProperties oidcProperties;
	private final AuthProperties authProperties;
	private final RateLimiter rateLimiter;
	private final AuditEventStore audit;
	private final ObjectMapper objectMapper;

	public DeviceFlowService(DeviceFlowRepository deviceFlows, OidcProperties oidcProperties,
			AuthProperties authProperties, RateLimiter rateLimiter, AuditEventStore audit, ObjectMapper objectMapper) {
		this.deviceFlows = deviceFlows;
		this.oidcProperties = oidcProperties;
		this.authProperties = authProperties;
		this.rateLimiter = rateLimiter;
		this.audit = audit;
		this.objectMapper = objectMapper;
	}

	public record Begun(UUID deviceFlowId, String userCode, String deviceCode, int intervalSeconds,
			long expiresInSeconds) {
	}

	/**
	 * {@code sshSourceIp} is the SSH client's address the flow was begun with: an
	 * APPROVED flow's pin token is bound to it.
	 */
	public record Status(UUID deviceFlowId, String status, String identity, Boolean sourceContextMatch,
			String sshSourceIp) {
	}

	public Mono<Begun> begin(String sshSourceIp, String connectionBinding) {
		return begin(sshSourceIp, connectionBinding, null, null);
	}

	/**
	 * @param requestedLogin
	 *            display-only: the login the Gateway parsed from the SSH user name
	 * @param requestedNode
	 *            display-only: the node it parsed; both are kept only if
	 *            {@link #displayable} and never used to authorize
	 */
	public Mono<Begun> begin(String sshSourceIp, String connectionBinding, String requestedLogin,
			String requestedNode) {
		String deviceCode = Secrets.randomToken(32);
		String userCode = Secrets.randomUserCode();
		int interval = (int) oidcProperties.getDevice().getPollInterval().toSeconds();
		Instant expiresAt = Instant.now().plus(oidcProperties.getDevice().getExpiry());
		DeviceFlow flow = DeviceFlow.create(Secrets.sha256Hex(deviceCode), Secrets.sha256Hex(userCode),
				connectionBinding, sshSourceIp, interval, expiresAt, displayable(requestedLogin),
				displayable(requestedNode));
		return deviceFlows.save(flow)
				.flatMap(saved -> audit
						.record("gateway", null, "device.begin", "success", null, null,
								Map.of("device_flow_id", saved.id().toString()))
						.thenReturn(new Begun(saved.id(), userCode, deviceCode, interval,
								oidcProperties.getDevice().getExpiry().toSeconds())));
	}

	public Mono<DeviceFlow> pendingByUserCode(String userCode) {
		String normalized = normalizeUserCode(userCode);
		if (normalized == null) {
			return Mono.empty();
		}
		return deviceFlows.findByUserCodeHash(Secrets.sha256Hex(normalized)).filter(DeviceFlowService::isPending);
	}

	/**
	 * The canonical {@code XXXX-XXXX} form of a user code as a person might type it
	 * - any case, with or without the dash or spaces (RFC 8628 §6.1) - or
	 * {@code null} if it cannot be one: eight characters of the base32 alphabet
	 * {@link Secrets#randomUserCode()} draws from.
	 */
	public static String normalizeUserCode(String typed) {
		if (typed == null || typed.length() > 32) {
			return null;
		}
		StringBuilder code = new StringBuilder(9);
		for (int i = 0; i < typed.length(); i++) {
			char c = Character.toUpperCase(typed.charAt(i));
			if (c == '-' || c == ' ') {
				continue;
			}
			if (!(c >= 'A' && c <= 'Z' || c >= '2' && c <= '7')) {
				return null;
			}
			code.append(c);
		}
		return code.length() == 8 ? code.insert(4, '-').toString() : null;
	}

	/**
	 * A Gateway-reported target value fit to show a person, or {@code null}: at
	 * most {@value #MAX_DISPLAY_BYTES} UTF-8 bytes, with no control or format
	 * character. Format characters include the bidirectional overrides and
	 * zero-width marks that would let a crafted user name make one target read as
	 * another.
	 */
	public static String displayable(String value) {
		if (value == null || value.isBlank() || value.getBytes(StandardCharsets.UTF_8).length > MAX_DISPLAY_BYTES) {
			return null;
		}
		for (int i = 0; i < value.length();) {
			int cp = value.codePointAt(i);
			int type = Character.getType(cp);
			if (type == Character.CONTROL || type == Character.FORMAT || type == Character.LINE_SEPARATOR
					|| type == Character.PARAGRAPH_SEPARATOR || type == Character.SURROGATE
					|| type == Character.UNASSIGNED || type == Character.PRIVATE_USE) {
				return null;
			}
			i += Character.charCount(cp);
		}
		return value;
	}

	/** A flow the user can still approve or deny: pending and unexpired. */
	public Mono<DeviceFlow> pending(UUID deviceFlowId) {
		return deviceFlows.findById(deviceFlowId).filter(DeviceFlowService::isPending);
	}

	/**
	 * Empty when the flow is no longer pending (already answered, expired, or
	 * answered concurrently from another tab).
	 */
	public Mono<DeviceFlow> approve(UUID deviceFlowId, String identity, String approverSourceIp) {
		return decide(deviceFlowId, identity, approverSourceIp, true);
	}

	/** The user refused the request on the confirmation page. */
	public Mono<DeviceFlow> deny(UUID deviceFlowId, String identity, String approverSourceIp) {
		return decide(deviceFlowId, identity, approverSourceIp, false);
	}

	private Mono<DeviceFlow> decide(UUID deviceFlowId, String identity, String approverSourceIp, boolean approved) {
		return deviceFlows.findById(deviceFlowId).filter(DeviceFlowService::isPending).flatMap(flow -> {
			Boolean match = sourceContextMatch(approverSourceIp, flow.sourceIp());
			// Fail closed under enforcement: an indeterminate (null) correlation denies
			// too, so an attacker cannot bypass the binding by blanking a source.
			boolean enforced = approved && oidcProperties.getDevice().isEnforceSourceMatch()
					&& !Boolean.TRUE.equals(match);
			boolean deny = !approved || enforced;
			ObjectNode context = objectMapper.createObjectNode();
			context.put("approver_source_ip", approverSourceIp == null ? "" : approverSourceIp);
			context.put("ssh_source_ip", flow.sourceIp() == null ? "" : flow.sourceIp());
			DeviceFlow updated = deny
					? flow.authorized(identity, Instant.now(), approverSourceIp, context, match).withStatus("denied")
					: flow.authorized(identity, Instant.now(), approverSourceIp, context, match);
			return deviceFlows.save(updated).flatMap(saved -> audit.record(AuditRecord
					.builder(identity, identity, "device.approve", deny ? "denied" : "success")
					.detail(Map.of("device_flow_id", deviceFlowId.toString(), "decision", approved ? "approve" : "deny",
							"source_context_match", String.valueOf(match), "enforced", String.valueOf(enforced)))
					.sourceIp(AuditSourceIp.isCanonicalLiteral(approverSourceIp) ? approverSourceIp : null).build())
					.thenReturn(saved));
		}).onErrorResume(OptimisticLockingFailureException.class, raced -> Mono.empty());
	}

	private static boolean isPending(DeviceFlow flow) {
		return "pending".equals(flow.status()) && flow.expiresAt().isAfter(Instant.now());
	}

	public Mono<Status> poll(String deviceCode) {
		String hash = Secrets.sha256Hex(deviceCode == null ? "" : deviceCode);
		return rateLimiter.tryAcquire("device:poll:" + hash, authProperties.getDevicePoll()).flatMap(allowed -> {
			if (!allowed) {
				return Mono.error(new RateLimited());
			}
			return deviceFlows.findByDeviceCodeHash(hash).flatMap(flow -> {
				if ("pending".equals(flow.status()) && !flow.expiresAt().isAfter(Instant.now())) {
					return deviceFlows.save(flow.withStatus("expired"))
							.thenReturn(new Status(flow.id(), "expired", null, null, null));
				}
				return Mono
						.just(new Status(flow.id(), flow.status(), flow.identity(), flow.sourceContextMatch(),
								flow.sourceIp()));
			});
		});
	}

	/**
	 * True exactly once per authorized flow, for the poll that gets its pin token:
	 * one login, at most one automatic pin, as a single-use OTP gives. A Gateway
	 * that loses that response gets no pin for this login.
	 */
	public Mono<Boolean> claimPinToken(UUID deviceFlowId) {
		return deviceFlows.claimPinToken(deviceFlowId).map(claimed -> claimed == 1);
	}

	public static final class RateLimited extends RuntimeException {
	}

	/**
	 * Whether the approving browser and the SSH client look like one network: the
	 * same address, or for IPv4 the same /24. {@code null} when either is unknown
	 * or malformed. A deny-only signal, never evidence of identity.
	 */
	public static Boolean sourceContextMatch(String approverIp, String sshIp) {
		if (approverIp == null || approverIp.isBlank() || sshIp == null || sshIp.isBlank()) {
			return null;
		}
		if (approverIp.equals(sshIp)) {
			return true;
		}
		// A soft correlation when the exact IPv4 differs (e.g. NAT within one /24).
		// Only
		// for IPv4 (a /24 is meaningless for IPv6); a malformed literal →
		// indeterminate.
		if (approverIp.indexOf(':') >= 0 || sshIp.indexOf(':') >= 0) {
			return false;
		}
		try {
			return Cidrs.contains(sshIp + "/24", approverIp);
		} catch (RuntimeException malformed) {
			return null;
		}
	}
}
