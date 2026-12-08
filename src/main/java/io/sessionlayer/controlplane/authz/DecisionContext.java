package io.sessionlayer.controlplane.authz;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * A signed connect-time decision. A session decision has no
 * {@code hopDecisionId}; a ProxyJump hop decision has one and nothing a session
 * needs (authz.proto, AuthorizePurpose), so its purpose is decided by the one
 * field and can never disagree with it.
 */
public record DecisionContext(UUID nodeId, String nodeName, List<String> allowedLogins, List<String> capabilities,
		String principal, Instant grantExpiry, long policyEpoch, Duration decisionTtl, UUID gatewayId, UUID sessionId,
		String sourceAddress, Instant issuedAt, String identity, List<String> identityGroups, List<String> nodeLabels,
		String accessModel, Integer idleTimeoutSeconds, Instant sessionDeadline, UUID hopDecisionId) {

	public DecisionContext {
		allowedLogins = List.copyOf(allowedLogins);
		capabilities = List.copyOf(capabilities);
		identityGroups = List.copyOf(identityGroups);
		nodeLabels = List.copyOf(nodeLabels);
	}

	/** A session decision. */
	public DecisionContext(UUID nodeId, String nodeName, List<String> allowedLogins, List<String> capabilities,
			String principal, Instant grantExpiry, long policyEpoch, Duration decisionTtl, UUID gatewayId,
			UUID sessionId, String sourceAddress, Instant issuedAt, String identity, List<String> identityGroups,
			List<String> nodeLabels, String accessModel, Integer idleTimeoutSeconds, Instant sessionDeadline) {
		this(nodeId, nodeName, allowedLogins, capabilities, principal, grantExpiry, policyEpoch, decisionTtl, gatewayId,
				sessionId, sourceAddress, issuedAt, identity, identityGroups, nodeLabels, accessModel,
				idleTimeoutSeconds, sessionDeadline, null);
	}

	/**
	 * A ProxyJump hop decision: the node, the caller's bindings and the end of the
	 * hop's signing window, and every session field empty.
	 */
	public static DecisionContext hop(UUID hopDecisionId, UUID nodeId, String nodeName, Instant signBefore,
			long policyEpoch, UUID gatewayId, String sourceAddress, Instant issuedAt, String identity) {
		return new DecisionContext(nodeId, nodeName, List.of(), List.of(), null, signBefore, policyEpoch, Duration.ZERO,
				gatewayId, null, sourceAddress, issuedAt, identity, List.of(), List.of(), null, null, null,
				hopDecisionId);
	}

	public boolean proxyJumpHop() {
		return hopDecisionId != null;
	}
}
