package io.sessionlayer.controlplane.authz;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

class SelectorsTest {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;

	@Test
	void identityByNameGroupOrAll() {
		assertThat(Selectors.identityMatches(AuthzFixtures.identity("alice"), "alice", List.of(),
				IdentityMatching.EMAIL::names)).isTrue();
		assertThat(Selectors.identityMatches(AuthzFixtures.identity("alice"), "bob", List.of(),
				IdentityMatching.EMAIL::names)).isFalse();
		assertThat(Selectors.identityMatches(AuthzFixtures.groups("admins"), "bob", List.of("admins"),
				IdentityMatching.EMAIL::names)).isTrue();
		assertThat(Selectors.identityMatches(AuthzFixtures.groups("admins"), "bob", List.of("devs"),
				IdentityMatching.EMAIL::names)).isFalse();
		assertThat(Selectors.identityMatches(AuthzFixtures.identityAll(), "anyone", List.of(),
				IdentityMatching.EMAIL::names)).isTrue();
		assertThat(Selectors.identityMatches(null, "alice", List.of(), IdentityMatching.EMAIL::names)).isFalse();
	}

	@Test
	void anAllowSelectsByGroupOnlyOnFreshMembership() {
		GroupMembership fresh = GroupMembership.known(List.of("admins"));
		GroupMembership stale = new GroupMembership(GroupMembership.Status.STALE, Set.of("admins"), Instant.EPOCH,
				"web_login", true);
		assertThat(Selectors.allowSubjectMatches(AuthzFixtures.groups("admins"), "bob", fresh, IdentityMatching.EMAIL))
				.isTrue();
		assertThat(Selectors.allowSubjectMatches(AuthzFixtures.groups("admins"), "bob", stale, IdentityMatching.EMAIL))
				.isFalse();
		assertThat(Selectors.allowSubjectMatches(AuthzFixtures.identity("bob"), "bob", stale, IdentityMatching.EMAIL))
				.isTrue();
	}

	@Test
	void aRestrictiveSelectorTreatsUnknownMembershipAsMembership() {
		GroupMembership missing = new GroupMembership(GroupMembership.Status.MISSING, Set.of(), null, null, true);
		GroupMembership missingLastKnown = missing.lastKnownOnly();
		GroupMembership staleMember = new GroupMembership(GroupMembership.Status.STALE, Set.of("admins"), Instant.EPOCH,
				"web_login", false);
		assertThat(Selectors.restrictiveSubjectMatches(AuthzFixtures.groups("admins"), "bob", missing,
				IdentityMatching.EMAIL)).isTrue();
		assertThat(Selectors.restrictiveSubjectMatches(AuthzFixtures.groups("admins"), "bob", missingLastKnown,
				IdentityMatching.EMAIL)).isFalse();
		assertThat(Selectors.restrictiveSubjectMatches(AuthzFixtures.groups("admins"), "bob", staleMember,
				IdentityMatching.EMAIL)).isTrue();
		assertThat(Selectors.restrictiveSubjectMatches(AuthzFixtures.identity("alice"), "bob", missing,
				IdentityMatching.EMAIL)).isFalse();
		assertThat(Selectors.restrictiveSubjectMatches(AuthzFixtures.groups(), "bob", missing, IdentityMatching.EMAIL))
				.isFalse();
	}

	@Test
	void labelAndAcrossKeysOrWithinAKey() {
		Map<String, String> labels = Map.of("env", "prod", "tier", "web");
		ObjectNode both = JSON.objectNode();
		both.set("env", JSON.objectNode().put("op", "eq").put("value", "prod"));
		both.set("tier", JSON.objectNode().put("op", "eq").put("value", "web"));
		assertThat(Selectors.labelMatches(both, labels)).isTrue();

		ObjectNode mismatch = JSON.objectNode();
		mismatch.set("env", JSON.objectNode().put("op", "eq").put("value", "prod"));
		mismatch.set("tier", JSON.objectNode().put("op", "eq").put("value", "db"));
		assertThat(Selectors.labelMatches(mismatch, labels)).isFalse();

		ArrayNode either = JSON.arrayNode();
		either.add(JSON.objectNode().put("op", "eq").put("value", "staging"));
		either.add(JSON.objectNode().put("op", "eq").put("value", "prod"));
		ObjectNode orKey = JSON.objectNode();
		orKey.set("env", either);
		assertThat(Selectors.labelMatches(orKey, labels)).isTrue();

		assertThat(Selectors.labelMatches(null, labels)).isTrue();
		assertThat(Selectors.labelMatches(AuthzFixtures.labelEq("region", "eu"), labels)).isFalse();
	}

	@Test
	void sourceIpIsADenyOnlyReducer() {
		assertThat(Selectors.sourceIpPasses(AuthzFixtures.sourceDeny("10.0.0.0/8"), "10.1.2.3")).isFalse();
		assertThat(Selectors.sourceIpPasses(AuthzFixtures.sourceDeny("10.0.0.0/8"), "192.168.1.1")).isTrue();
		assertThat(Selectors.sourceIpPasses(AuthzFixtures.sourcePermit("10.0.0.0/8"), "10.1.2.3")).isTrue();
		assertThat(Selectors.sourceIpPasses(AuthzFixtures.sourcePermit("10.0.0.0/8"), "192.168.1.1")).isFalse();
		assertThat(Selectors.sourceIpPasses(AuthzFixtures.sourceDeny("10.0.0.0/8"), null)).isFalse();
		assertThat(Selectors.sourceIpPasses(AuthzFixtures.sourcePermit("10.0.0.0/8"), null)).isFalse();
		assertThat(Selectors.sourceIpPasses(null, null)).isTrue();
	}
}
