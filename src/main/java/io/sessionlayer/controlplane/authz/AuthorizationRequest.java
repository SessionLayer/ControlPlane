package io.sessionlayer.controlplane.authz;

import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * Resolved decision input for the data-plane evaluator. Source IP is deny-only;
 * fails closed if unknown. Group membership is the CP's own (see
 * {@link GroupMembership}), never a Gateway-supplied list.
 */
public record AuthorizationRequest(String identity, GroupMembership membership, UUID nodeId,
		Map<String, String> nodeLabels, String sourceIp, String requestedPrincipal) {

	public AuthorizationRequest {
		// No membership given is unknown membership, never "no groups": a group deny,
		// lock or limit must not be dodged by omission.
		membership = (membership == null)
				? new GroupMembership(GroupMembership.Status.MISSING, Set.of(), null, null, true)
				: membership;
		nodeLabels = (nodeLabels == null) ? Map.of() : Map.copyOf(nodeLabels);
	}

	public AuthorizationRequest withMembership(GroupMembership replacement) {
		return new AuthorizationRequest(identity, replacement, nodeId, nodeLabels, sourceIp, requestedPrincipal);
	}
}
