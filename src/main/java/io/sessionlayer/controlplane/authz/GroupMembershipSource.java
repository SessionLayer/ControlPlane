package io.sessionlayer.controlplane.authz;

import java.time.Instant;
import reactor.core.publisher.Mono;

/**
 * The CP-side source of an identity's IdP group membership for data-plane
 * decisions. It is the only place connect authorization learns groups from:
 * group lists a Gateway sends are never read.
 */
public interface GroupMembershipSource {

	/**
	 * The identity's membership as of {@code now}. Never empty: an identity the
	 * source has no record of is {@link GroupMembership.Status#MISSING}. Errors
	 * propagate, and connect authorization fails closed on them.
	 */
	Mono<GroupMembership> membership(String identity, Instant now);
}
