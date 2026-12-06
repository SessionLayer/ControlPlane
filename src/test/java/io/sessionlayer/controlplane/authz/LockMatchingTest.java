package io.sessionlayer.controlplane.authz;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.authz.LockMatching.LockSubject;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

class LockMatchingTest {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;

	private static final LockSubject ALICE = new LockSubject("alice", "11111111-1111-1111-1111-111111111111",
			Map.of("env", "prod", "tier", "db"), Set.of("deploy", "root"), "deploy", Set.of("admins", "oncall"));

	@Test
	void pluralIdentitiesMatchOnlyTheNamedSubject() {
		assertThat(LockMatching.matches(array("identities", "bob", "alice"), ALICE, IdentityMatching.EMAIL)).isTrue();
		assertThat(LockMatching.matches(array("identities", "bob", "carol"), ALICE, IdentityMatching.EMAIL)).isFalse();
	}

	@Test
	void pluralGroupsMatchOnMembership() {
		assertThat(LockMatching.matches(array("groups", "oncall"), ALICE, IdentityMatching.EMAIL)).isTrue();
		assertThat(LockMatching.matches(array("groups", "wheel"), ALICE, IdentityMatching.EMAIL)).isFalse();
	}

	@Test
	void unknownMembershipMatchesAnyGroupFacetButNothingElse() {
		LockSubject unknown = new LockSubject("carol", "33333333-3333-3333-3333-333333333333", Map.of("env", "dev"),
				Set.of("deploy"), "deploy", Set.of(), true);
		assertThat(LockMatching.matches(array("groups", "contractors"), unknown, IdentityMatching.EMAIL)).isTrue();
		assertThat(LockMatching.matches(JSON.objectNode().put("group", "contractors"), unknown, IdentityMatching.EMAIL))
				.isTrue();
		assertThat(LockMatching.matches(array("identities", "bob"), unknown, IdentityMatching.EMAIL)).isFalse();
		assertThat(LockMatching.matches(array("node_labels", "env=prod"), unknown, IdentityMatching.EMAIL)).isFalse();
		// An empty groups facet names no group, so there is nothing to be a member of.
		assertThat(LockMatching.matches(array("groups"), unknown, IdentityMatching.EMAIL)).isFalse();
	}

	@Test
	void knownMembershipStillMatchesOnlyByIntersection() {
		LockSubject known = new LockSubject("carol", "33333333-3333-3333-3333-333333333333", Map.of(), Set.of(),
				"deploy", Set.of("staff"), false);
		assertThat(LockMatching.matches(array("groups", "contractors"), known, IdentityMatching.EMAIL)).isFalse();
		assertThat(LockMatching.matches(array("groups", "staff"), known, IdentityMatching.EMAIL)).isTrue();
	}

	@Test
	void pluralNodeIdsMatchTheTargetNode() {
		assertThat(LockMatching.matches(array("node_ids", "11111111-1111-1111-1111-111111111111"), ALICE,
				IdentityMatching.EMAIL)).isTrue();
		assertThat(LockMatching.matches(array("node_ids", "22222222-2222-2222-2222-222222222222"), ALICE,
				IdentityMatching.EMAIL)).isFalse();
	}

	@Test
	void pluralPrincipalsMatchRequestedOrAllowedLogin() {
		assertThat(LockMatching.matches(array("principals", "deploy"), ALICE, IdentityMatching.EMAIL)).isTrue();
		assertThat(LockMatching.matches(array("principals", "root"), ALICE, IdentityMatching.EMAIL)).isTrue();
		assertThat(LockMatching.matches(array("principals", "nobody"), ALICE, IdentityMatching.EMAIL)).isFalse();
	}

	@Test
	void pluralNodeLabelsMatchKeyEqualsValue() {
		assertThat(LockMatching.matches(array("node_labels", "env=prod"), ALICE, IdentityMatching.EMAIL)).isTrue();
		assertThat(LockMatching.matches(array("node_labels", "env=dev"), ALICE, IdentityMatching.EMAIL)).isFalse();
	}

	@Test
	void malformedNodeLabelFailsClosed() {
		assertThat(LockMatching.matches(array("node_labels", "no-equals-sign"), ALICE, IdentityMatching.EMAIL))
				.isTrue();
	}

	@Test
	void explicitAllMatchesEverything() {
		assertThat(LockMatching.matches(JSON.objectNode().put("all", true), ALICE, IdentityMatching.EMAIL)).isTrue();
	}

	@Test
	void allFalseWithANonMatchingFacetDoesNotMatch() {
		ObjectNode target = JSON.objectNode().put("all", false);
		target.set("identities", JSON.arrayNode().add("bob"));
		assertThat(LockMatching.matches(target, ALICE, IdentityMatching.EMAIL)).isFalse();
	}

	@Test
	void singularFacetsStillMatch() {
		assertThat(LockMatching.matches(JSON.objectNode().put("identity", "alice"), ALICE, IdentityMatching.EMAIL))
				.isTrue();
		assertThat(LockMatching.matches(JSON.objectNode().put("principal", "root"), ALICE, IdentityMatching.EMAIL))
				.isTrue();
	}

	@Test
	void emptyOrUnrecognisedTargetFailsClosed() {
		assertThat(LockMatching.matches(JSON.objectNode(), ALICE, IdentityMatching.EMAIL)).isTrue();
		assertThat(LockMatching.matches(JSON.objectNode().put("mystery", "x"), ALICE, IdentityMatching.EMAIL)).isTrue();
	}

	private static ObjectNode array(String key, String... values) {
		ArrayNode array = JSON.arrayNode();
		for (String value : values) {
			array.add(value);
		}
		return JSON.objectNode().set(key, array);
	}
}
