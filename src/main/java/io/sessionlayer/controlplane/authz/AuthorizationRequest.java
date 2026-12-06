package io.sessionlayer.controlplane.authz;

import java.util.List;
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

	/** A request whose groups are already known and fresh. */
	public AuthorizationRequest(String identity, List<String> groups, UUID nodeId, Map<String, String> nodeLabels,
			String sourceIp, String requestedPrincipal) {
		this(identity, GroupMembership.known(groups), nodeId, nodeLabels, sourceIp, requestedPrincipal);
	}

	/** The groups an allow may select on (fresh membership only). */
	public List<String> groups() {
		return List.copyOf(membership.allowGroups());
	}

	public AuthorizationRequest withMembership(GroupMembership replacement) {
		return new AuthorizationRequest(identity, replacement, nodeId, nodeLabels, sourceIp, requestedPrincipal);
	}
}
