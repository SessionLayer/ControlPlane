package io.sessionlayer.controlplane.groups;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.sessionlayer.controlplane.authz.GroupMembership;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.oidc.GroupsClaim;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.JsonNodeFactory;

class GroupSnapshotServiceTest {

	private static final Instant NOW = Instant.parse("2026-12-06T12:00:00Z");

	@Test
	void anAssertionYoungerThanTheTtlIsFresh() {
		GroupMembership membership = service(GroupSnapshotProperties.StalePolicy.DENY)
				.classify(snapshot(NOW.minus(Duration.ofHours(11).plusMinutes(59)), "sre"), false, NOW);
		assertThat(membership.status()).isEqualTo(GroupMembership.Status.FRESH);
		assertThat(membership.allowGroups()).containsExactly("sre");
		assertThat(membership.restrictUnknown()).isFalse();
	}

	@Test
	void anAssertionExactlyTheTtlOldIsStaleAndUnderTheDenyPolicyRestricts() {
		GroupMembership membership = service(GroupSnapshotProperties.StalePolicy.DENY)
				.classify(snapshot(NOW.minus(Duration.ofHours(12)), "sre"), false, NOW);
		assertThat(membership.status()).isEqualTo(GroupMembership.Status.STALE);
		assertThat(membership.allowGroups()).isEmpty();
		assertThat(membership.restrictiveGroups()).containsExactly("sre");
		assertThat(membership.restrictUnknown()).isTrue();
	}

	@Test
	void theLastKnownPolicyNeverTreatsUnknownAsMembership() {
		GroupSnapshotService service = service(GroupSnapshotProperties.StalePolicy.LAST_KNOWN);
		assertThat(service.classify(snapshot(NOW.minus(Duration.ofDays(3)), "sre"), false, NOW).restrictUnknown())
				.isFalse();
		assertThat(service.classify(null, false, NOW).restrictUnknown()).isFalse();
		assertThat(service.classify(null, false, NOW).status()).isEqualTo(GroupMembership.Status.MISSING);
	}

	@Test
	void noSnapshotIsMissingForAPersonAndKnownEmptyForAMachine() {
		GroupSnapshotService service = service(GroupSnapshotProperties.StalePolicy.DENY);
		GroupMembership person = service.classify(null, false, NOW);
		assertThat(person.status()).isEqualTo(GroupMembership.Status.MISSING);
		assertThat(person.restrictUnknown()).isTrue();

		GroupMembership machine = service.classify(null, true, NOW);
		assertThat(machine.status()).isEqualTo(GroupMembership.Status.NONE);
		assertThat(machine.restrictUnknown()).isFalse();
		assertThat(machine.restrictiveGroups()).isEmpty();
	}

	@Test
	void anIdpSnapshotOutranksAServiceAccountOfTheSameName() {
		// The classifier is only told "machine" when no snapshot exists; a snapshot
		// row means the IdP vouched for this identity, so its groups are what count.
		GroupMembership membership = service(GroupSnapshotProperties.StalePolicy.DENY)
				.classify(snapshot(NOW.minusSeconds(60), "contractors"), true, NOW);
		assertThat(membership.status()).isEqualTo(GroupMembership.Status.FRESH);
		assertThat(membership.restrictiveGroups()).containsExactly("contractors");
	}

	@Test
	void theTtlIsConfigurable() {
		GroupSnapshotProperties properties = new GroupSnapshotProperties();
		properties.setSnapshotTtl(Duration.ofMinutes(30));
		GroupSnapshotService service = new GroupSnapshotService(null, null, null, null, null, null, properties,
				new SimpleMeterRegistry(), IdentityMatching.EMAIL);
		assertThat(service.classify(snapshot(NOW.minus(Duration.ofMinutes(31)), "sre"), false, NOW).status())
				.isEqualTo(GroupMembership.Status.STALE);
		assertThat(service.classify(snapshot(NOW.minus(Duration.ofMinutes(29)), "sre"), false, NOW).status())
				.isEqualTo(GroupMembership.Status.FRESH);
	}

	@Test
	void aTokenWithoutTheGroupsClaimAssertsNothingAndTouchesNoStore() {
		// No database is wired: reaching it would throw.
		GroupSnapshotService service = service(GroupSnapshotProperties.StalePolicy.DENY);
		assertThat(service.capture("alice", GroupsClaim.absent(), NOW, GroupSnapshotSource.WEB_LOGIN, "sub").block())
				.isFalse();
		assertThat(service.observeBearer("alice", GroupsClaim.absent(), NOW, "sub").block()).isFalse();
	}

	@Test
	void anInvalidatedSnapshotIsStaleHoweverRecentItsAssertion() {
		GroupSnapshotService.Snapshot invalidated = new GroupSnapshotService.Snapshot(new String[]{"sre"},
				NOW.minusSeconds(60), "web_login", true);
		GroupMembership membership = service(GroupSnapshotProperties.StalePolicy.DENY).classify(invalidated, false,
				NOW);
		assertThat(membership.status()).isEqualTo(GroupMembership.Status.STALE);
		assertThat(membership.allowGroups()).isEmpty();
		assertThat(membership.restrictiveGroups()).containsExactly("sre");
		assertThat(membership.restrictUnknown()).isTrue();
	}

	@Test
	void capturedGroupsAreDedupedSortedAndBlankFree() {
		assertThat(GroupSnapshotService.normalize(Arrays.asList("sre", "", null, "admins", "sre", " ")))
				.containsExactly("admins", "sre");
		// A control character cannot be stored; such a name is dropped instead of
		// failing the whole capture.
		assertThat(GroupSnapshotService.normalize(List.of("staff", "x\u0000y", "tab\tbed"))).containsExactly("staff");
		assertThat(GroupSnapshotService.normalize(null)).isEmpty();
	}

	@Test
	void groupTargetedLocksAreRecognisedInBothShapes() {
		JsonNodeFactory json = JsonNodeFactory.instance;
		assertThat(GroupSnapshotService.targetsGroups(json.objectNode().put("group", "contractors"))).isTrue();
		var plural = json.objectNode();
		plural.set("groups", json.arrayNode().add("contractors"));
		assertThat(GroupSnapshotService.targetsGroups(plural)).isTrue();
		var empty = json.objectNode();
		empty.set("groups", json.arrayNode());
		assertThat(GroupSnapshotService.targetsGroups(empty)).isFalse();
		assertThat(GroupSnapshotService.targetsGroups(json.objectNode().put("identity", "alice"))).isFalse();
		assertThat(GroupSnapshotService.targetsGroups(null)).isFalse();
	}

	@Test
	void propertiesRefuseATtlBelowTheFloorAndANonPositiveExpansionCap() {
		GroupSnapshotProperties tooShort = new GroupSnapshotProperties();
		tooShort.setSnapshotTtl(Duration.ofSeconds(30));
		assertThatThrownBy(tooShort::validate).isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("snapshot-ttl");

		GroupSnapshotProperties noCap = new GroupSnapshotProperties();
		noCap.setMaxLockExpansion(0);
		assertThatThrownBy(noCap::validate).isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("max-lock-expansion");

		GroupSnapshotProperties defaults = new GroupSnapshotProperties();
		defaults.validate();
		assertThat(defaults.getSnapshotTtl()).isEqualTo(Duration.ofHours(12));
		assertThat(defaults.getStalePolicy()).isEqualTo(GroupSnapshotProperties.StalePolicy.DENY);
	}

	private static GroupSnapshotService service(GroupSnapshotProperties.StalePolicy policy) {
		GroupSnapshotProperties properties = new GroupSnapshotProperties();
		properties.setStalePolicy(policy);
		return new GroupSnapshotService(null, null, null, null, null, null, properties, new SimpleMeterRegistry(),
				IdentityMatching.EMAIL);
	}

	private static GroupSnapshotService.Snapshot snapshot(Instant assertedAt, String... groups) {
		return new GroupSnapshotService.Snapshot(List.of(groups).toArray(String[]::new), assertedAt, "web_login",
				false);
	}
}
