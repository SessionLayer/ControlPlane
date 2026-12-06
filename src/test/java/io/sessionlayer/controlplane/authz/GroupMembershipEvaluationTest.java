package io.sessionlayer.controlplane.authz;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.data.config.DpRule;
import io.sessionlayer.controlplane.data.runtime.AccessLock;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The evaluator's group semantics (D26): an allow selects by group only on
 * fresh membership; a deny rule or a lock selects on the last-known groups and,
 * under the deny stale policy, on unknown membership.
 */
class GroupMembershipEvaluationTest {

	private static final Instant ASSERTED = Instant.parse("2026-07-10T20:00:00Z");

	private final PolicyEngine engine = new DenyOverridesPolicyEngine(IdentityMatching.EMAIL);

	private final DpRule groupAllow = AuthzFixtures.allow("group-allow", AuthzFixtures.groups("sre"), List.of("deploy"),
			List.of("shell"));
	private final DpRule identityAllow = AuthzFixtures.allow("identity-allow", AuthzFixtures.identity("alice"),
			List.of("deploy"), List.of("shell"));
	private final DpRule groupDeny = AuthzFixtures.deny("contractors-never", AuthzFixtures.groups("contractors"));
	private final AccessLock groupLock = AuthzFixtures.lock(AuthzFixtures.lockGroup("contractors"));
	private final AccessLock groupsLock = AuthzFixtures.lock(groupsTarget("contractors"));

	enum Case {
		FRESH_MEMBER, FRESH_NON_MEMBER, STALE_MEMBER, STALE_NON_MEMBER, MISSING, MACHINE
	}

	@Test
	void aGroupAllowMatchesOnlyAFreshAssertion() {
		assertThat(decide(groupAllow, member("sre", GroupMembership.Status.FRESH, true)).allowed()).isTrue();
		assertThat(decide(groupAllow, member("sre", GroupMembership.Status.STALE, true)).reason())
				.isEqualTo(DataPlaneDecision.Reason.NO_MATCHING_ALLOW);
		assertThat(decide(groupAllow, member("sre", GroupMembership.Status.STALE, false)).reason())
				.isEqualTo(DataPlaneDecision.Reason.NO_MATCHING_ALLOW);
		assertThat(decide(groupAllow, missing(true)).reason()).isEqualTo(DataPlaneDecision.Reason.NO_MATCHING_ALLOW);
		assertThat(decide(groupAllow, GroupMembership.none()).reason())
				.isEqualTo(DataPlaneDecision.Reason.NO_MATCHING_ALLOW);
	}

	@ParameterizedTest
	@EnumSource(Case.class)
	void aGroupDenyAppliesToMembersAndUnknownMembershipUnderTheDenyPolicy(Case c) {
		DataPlaneDecision decision = engine.evaluate(request(membershipFor(c, true)), List.of(identityAllow, groupDeny),
				List.of(), AuthzFixtures.now());
		boolean denied = switch (c) {
			case FRESH_MEMBER, STALE_MEMBER, STALE_NON_MEMBER, MISSING -> true;
			case FRESH_NON_MEMBER, MACHINE -> false;
		};
		assertThat(decision.allowed()).as("%s", c).isEqualTo(!denied);
		if (denied) {
			assertThat(decision.reason()).isEqualTo(DataPlaneDecision.Reason.EXPLICIT_DENY);
			assertThat(decision.matchedRuleName()).isEqualTo("contractors-never");
		}
	}

	@ParameterizedTest
	@EnumSource(Case.class)
	void underTheLastKnownPolicyOnlyLastKnownMembersAreDenied(Case c) {
		DataPlaneDecision decision = engine.evaluate(request(membershipFor(c, false)),
				List.of(identityAllow, groupDeny), List.of(), AuthzFixtures.now());
		boolean denied = c == Case.FRESH_MEMBER || c == Case.STALE_MEMBER;
		assertThat(decision.allowed()).as("%s", c).isEqualTo(!denied);
	}

	@ParameterizedTest
	@EnumSource(Case.class)
	void aGroupLockAppliesToMembersAndUnknownMembershipInBothFacetShapes(Case c) {
		boolean locked = switch (c) {
			case FRESH_MEMBER, STALE_MEMBER, STALE_NON_MEMBER, MISSING -> true;
			case FRESH_NON_MEMBER, MACHINE -> false;
		};
		for (AccessLock lock : List.of(groupLock, groupsLock)) {
			DataPlaneDecision decision = engine.evaluate(request(membershipFor(c, true)), List.of(identityAllow),
					List.of(lock), AuthzFixtures.now());
			assertThat(decision.reason() == DataPlaneDecision.Reason.LOCKED).as("%s %s", c, lock.targetSelector())
					.isEqualTo(locked);
		}
	}

	@Test
	void unknownMembershipDoesNotTripRulesOrLocksThatNameNoGroup() {
		DpRule identityDeny = AuthzFixtures.deny("deny-bob", AuthzFixtures.identity("bob"));
		AccessLock identityLock = AuthzFixtures.lock(AuthzFixtures.lockIdentity("bob"));
		DpRule emptyGroupsDeny = AuthzFixtures.deny("empty-groups", AuthzFixtures.groups());
		DataPlaneDecision decision = engine.evaluate(request(missing(true)),
				List.of(identityAllow, identityDeny, emptyGroupsDeny), List.of(identityLock), AuthzFixtures.now());
		assertThat(decision.allowed()).isTrue();
	}

	@Test
	void unknownMembershipNeverSatisfiesAGroupAllowEvenUnderTheDenyPolicy() {
		DataPlaneDecision decision = engine.evaluate(
				new AuthorizationRequest("carol", missing(true), UUID.randomUUID(), Map.of(), "10.0.0.1", "deploy"),
				List.of(groupAllow), List.of(), AuthzFixtures.now());
		assertThat(decision.reason()).isEqualTo(DataPlaneDecision.Reason.NO_MATCHING_ALLOW);
	}

	private DataPlaneDecision decide(DpRule rule, GroupMembership membership) {
		return engine.evaluate(
				new AuthorizationRequest("carol", membership, UUID.randomUUID(), Map.of(), "10.0.0.1", "deploy"),
				List.of(rule), List.of(), AuthzFixtures.now());
	}

	private static AuthorizationRequest request(GroupMembership membership) {
		return new AuthorizationRequest("alice", membership, UUID.randomUUID(), Map.of(), "10.0.0.1", "deploy");
	}

	private static GroupMembership membershipFor(Case c, boolean denyPolicy) {
		return switch (c) {
			case FRESH_MEMBER -> member("contractors", GroupMembership.Status.FRESH, denyPolicy);
			case FRESH_NON_MEMBER -> member("staff", GroupMembership.Status.FRESH, denyPolicy);
			case STALE_MEMBER -> member("contractors", GroupMembership.Status.STALE, denyPolicy);
			case STALE_NON_MEMBER -> member("staff", GroupMembership.Status.STALE, denyPolicy);
			case MISSING -> missing(denyPolicy);
			case MACHINE -> GroupMembership.none();
		};
	}

	private static GroupMembership member(String group, GroupMembership.Status status, boolean denyPolicy) {
		return new GroupMembership(status, Set.of(group), ASSERTED, "web_login", denyPolicy);
	}

	private static GroupMembership missing(boolean denyPolicy) {
		return new GroupMembership(GroupMembership.Status.MISSING, Set.of(), null, null, denyPolicy);
	}

	private static ObjectNode groupsTarget(String... groups) {
		ObjectNode target = JsonNodeFactory.instance.objectNode();
		target.set("groups", AuthzFixtures.stringArray(groups));
		return target;
	}
}
