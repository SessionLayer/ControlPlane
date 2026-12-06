package io.sessionlayer.controlplane.authz;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

class GroupMembershipTest {

	private static final Instant ASSERTED = Instant.parse("2026-12-01T08:00:00Z");

	@Test
	void onlyAFreshAssertionSelectsAnAllow() {
		assertThat(membership(GroupMembership.Status.FRESH, true).allowGroups()).containsExactly("sre");
		assertThat(membership(GroupMembership.Status.STALE, true).allowGroups()).isEmpty();
		assertThat(GroupMembership.none().allowGroups()).isEmpty();
	}

	@Test
	void restrictiveSelectionKeepsTheLastKnownGroupsHoweverOld() {
		assertThat(membership(GroupMembership.Status.FRESH, true).restrictiveGroups()).containsExactly("sre");
		assertThat(membership(GroupMembership.Status.STALE, true).restrictiveGroups()).containsExactly("sre");
	}

	@Test
	void unknownMembershipRestrictsOnlyWhenStaleOrMissingAndThePolicySaysSo() {
		assertThat(membership(GroupMembership.Status.STALE, true).restrictUnknown()).isTrue();
		assertThat(new GroupMembership(GroupMembership.Status.MISSING, Set.of(), null, null, true).restrictUnknown())
				.isTrue();
		assertThat(membership(GroupMembership.Status.STALE, false).restrictUnknown()).isFalse();
		// A known membership is never "unknown", whatever the caller passes.
		assertThat(membership(GroupMembership.Status.FRESH, true).restrictUnknown()).isFalse();
		assertThat(new GroupMembership(GroupMembership.Status.NONE, Set.of(), null, null, true).restrictUnknown())
				.isFalse();
	}

	@Test
	void lastKnownOnlySwitchesTheUnknownRuleOffAndKeepsTheRest() {
		GroupMembership stale = membership(GroupMembership.Status.STALE, true);
		GroupMembership lastKnown = stale.lastKnownOnly();
		assertThat(lastKnown.restrictUnknown()).isFalse();
		assertThat(lastKnown.status()).isEqualTo(GroupMembership.Status.STALE);
		assertThat(lastKnown.restrictiveGroups()).containsExactly("sre");
		assertThat(lastKnown.assertedAt()).isEqualTo(ASSERTED);
	}

	@Test
	void labelsAreTheAuditVocabulary() {
		assertThat(membership(GroupMembership.Status.FRESH, true).label()).isEqualTo("fresh");
		assertThat(membership(GroupMembership.Status.STALE, true).label()).isEqualTo("stale");
		assertThat(new GroupMembership(GroupMembership.Status.MISSING, Set.of(), null, null, true).label())
				.isEqualTo("missing");
		assertThat(GroupMembership.none().label()).isEqualTo("machine");
	}

	@Test
	void sortedGroupsAreStableForTheSignedContext() {
		GroupMembership membership = GroupMembership.known(List.of("zeta", "alpha", "mid"));
		assertThat(membership.sortedRestrictiveGroups()).containsExactly("alpha", "mid", "zeta");
	}

	@Test
	void aStatusIsRequired() {
		assertThatThrownBy(() -> new GroupMembership(null, Set.of(), null, null, false))
				.isInstanceOf(IllegalArgumentException.class);
	}

	private static GroupMembership membership(GroupMembership.Status status, boolean restrictUnknown) {
		return new GroupMembership(status, Set.of("sre"), ASSERTED, "web_login", restrictUnknown);
	}
}
