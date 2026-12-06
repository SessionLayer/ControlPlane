package io.sessionlayer.controlplane.groups;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.authz.GroupMembership;
import io.sessionlayer.controlplane.grpc.v1.Heartbeat;
import io.sessionlayer.controlplane.grpc.v1.Lock;
import io.sessionlayer.controlplane.grpc.v1.LockEvent;
import io.sessionlayer.controlplane.grpc.v1.LockRemoval;
import io.sessionlayer.controlplane.grpc.v1.LockSnapshot;
import io.sessionlayer.controlplane.grpc.v1.LockTarget;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class GroupLockExpansionTest {

	private static final Instant ASSERTED = Instant.parse("2026-12-06T08:00:00Z");
	private static final UUID GATEWAY = UUID.fromString("0195b2f0-3c6a-7000-8000-000000000001");

	private final GroupSnapshotProperties properties = new GroupSnapshotProperties();
	// No database: these tests exercise the pure expansion and the paths that must
	// not read at all.
	private final GroupLockExpansion expansion = new GroupLockExpansion(null, null, properties, null);

	@Test
	void aGroupLockNamesLiveMembersAndUnknownMembershipButNotOthers() {
		List<GroupLockExpansion.LiveMember> live = List.of(member("member@corp", fresh("contractors")),
				member("staff@corp", fresh("staff")), member("stale-member@corp", stale("contractors", true)),
				member("stale-staff@corp", stale("staff", true)), member("never@corp", missing(true)),
				member("robot", GroupMembership.none()));

		Lock expanded = expansion.expand(groupLock("contractors"), live);

		assertThat(expanded.getTarget().getIdentitiesList()).containsExactly("member@corp", "never@corp",
				"stale-member@corp", "stale-staff@corp");
		assertThat(expanded.getTarget().getGroupsList()).containsExactly("contractors");
		assertThat(expanded.getTarget().getAll()).isFalse();
	}

	@Test
	void underTheLastKnownPolicyOnlyLastKnownMembersAreNamed() {
		List<GroupLockExpansion.LiveMember> live = List.of(member("stale-member@corp", stale("contractors", false)),
				member("stale-staff@corp", stale("staff", false)), member("never@corp", missing(false)));

		Lock expanded = expansion.expand(groupLock("contractors"), live);

		assertThat(expanded.getTarget().getIdentitiesList()).containsExactly("stale-member@corp");
	}

	@Test
	void identitiesTheLockAlreadyNamesAreNotRepeated() {
		Lock lock = groupLock("contractors").toBuilder()
				.setTarget(LockTarget.newBuilder().addGroups("contractors").addIdentities("member@corp")).build();
		Lock expanded = expansion.expand(lock, List.of(member("member@corp", fresh("contractors"))));
		assertThat(expanded.getTarget().getIdentitiesList()).containsExactly("member@corp");
	}

	@Test
	void overTheExpansionCapTheLockCoversEveryoneOnThatGateway() {
		properties.setMaxLockExpansion(2);
		List<GroupLockExpansion.LiveMember> live = List.of(member("a@corp", missing(true)),
				member("b@corp", missing(true)), member("c@corp", missing(true)));

		Lock expanded = expansion.expand(groupLock("contractors"), live);

		assertThat(expanded.getTarget().getAll()).isTrue();
	}

	@Test
	void locksWithoutAGroupAreUntouched() {
		Lock identityLock = Lock.newBuilder().setLockId("l-1").setTarget(LockTarget.newBuilder().addIdentities("alice"))
				.build();
		assertThat(expansion.expand(identityLock, List.of(member("x@corp", missing(true))))).isSameAs(identityLock);
	}

	@Test
	void eventsWithNoGroupLockPassThroughWithoutAnyRead() {
		LockEvent heartbeat = LockEvent.newBuilder().setHeartbeat(Heartbeat.newBuilder().setSentAtEpochSeconds(1))
				.build();
		assertThat(expansion.expand(heartbeat, GATEWAY).block()).isSameAs(heartbeat);

		LockEvent snapshot = LockEvent.newBuilder()
				.setSnapshot(LockSnapshot.newBuilder().addLocks(
						Lock.newBuilder().setLockId("l-2").setTarget(LockTarget.newBuilder().addIdentities("alice"))))
				.build();
		assertThat(expansion.expand(snapshot, GATEWAY).block()).isSameAs(snapshot);

		LockEvent removed = LockEvent.newBuilder().setRemoved(LockRemoval.newBuilder().setLockId("l-3")).build();
		assertThat(expansion.expand(removed, GATEWAY).block()).isSameAs(removed);
	}

	private static Lock groupLock(String group) {
		return Lock.newBuilder().setLockId("lock-" + group).setTarget(LockTarget.newBuilder().addGroups(group)).build();
	}

	private static GroupLockExpansion.LiveMember member(String identity, GroupMembership membership) {
		return new GroupLockExpansion.LiveMember(identity, membership);
	}

	private static GroupMembership fresh(String group) {
		return new GroupMembership(GroupMembership.Status.FRESH, Set.of(group), ASSERTED, "web_login", true);
	}

	private static GroupMembership stale(String group, boolean denyPolicy) {
		return new GroupMembership(GroupMembership.Status.STALE, Set.of(group), ASSERTED, "web_login", denyPolicy);
	}

	private static GroupMembership missing(boolean denyPolicy) {
		return new GroupMembership(GroupMembership.Status.MISSING, Set.of(), null, null, denyPolicy);
	}
}
