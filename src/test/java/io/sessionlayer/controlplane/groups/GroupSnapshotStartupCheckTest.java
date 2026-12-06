package io.sessionlayer.controlplane.groups;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.groups.GroupSnapshotStartupCheck.Counts;
import org.junit.jupiter.api.Test;

class GroupSnapshotStartupCheckTest {

	private static final GroupSnapshotProperties.StalePolicy DENY = GroupSnapshotProperties.StalePolicy.DENY;

	@Test
	void groupRestrictionsWithNoSnapshotsWarnThatEveryoneIsCovered() {
		String warning = GroupSnapshotStartupCheck.warning(new Counts(1, 2, 3, 0, 0), DENY);
		assertThat(warning).contains("1 deny rules", "2 locks", "3 session-limit policies")
				.contains("no identity has an IdP group snapshot yet").contains("fails closed");
	}

	@Test
	void mostlyStaleSnapshotsWarnToo() {
		assertThat(GroupSnapshotStartupCheck.warning(new Counts(1, 0, 0, 10, 4), DENY))
				.contains("4 of 10 IdP group snapshots are fresh");
		assertThat(GroupSnapshotStartupCheck.warning(new Counts(0, 1, 0, 10, 4),
				GroupSnapshotProperties.StalePolicy.LAST_KNOWN)).contains("last-known");
	}

	@Test
	void noWarningWithoutGroupRestrictionsOrWithMostlyFreshSnapshots() {
		assertThat(GroupSnapshotStartupCheck.warning(new Counts(0, 0, 0, 0, 0), DENY)).isNull();
		assertThat(GroupSnapshotStartupCheck.warning(new Counts(2, 1, 1, 10, 5), DENY)).isNull();
	}
}
