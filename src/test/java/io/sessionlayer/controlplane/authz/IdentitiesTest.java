package io.sessionlayer.controlplane.authz;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

class IdentitiesTest {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;

	/** {@code é} is the decomposed spelling of {@code é}. */
	@ParameterizedTest
	@CsvSource({"Mallory@Corp.Example, mallory@corp.example", "MALLORY@CORP.EXAMPLE, mallory@corp.example",
			"mallory@corp.example, mallory@corp.example", "René@corp.example, rené@corp.example",
			"RENÉ@corp.example, rené@corp.example"})
	void anEmailIsCaseFoldedAndComposed(String identity, String canonical) {
		assertThat(Identities.canonical(identity)).isEqualTo(canonical);
		assertThat(Identities.canonical(canonical)).isEqualTo(canonical);
	}

	/**
	 * Lower-casing İ decomposes it; the result is composed again, so it is stable.
	 */
	@Test
	void theCanonicalFormIsAFixedPoint() {
		String once = Identities.canonical("İnci@corp.example");
		assertThat(Identities.canonical(once)).isEqualTo(once);
	}

	/**
	 * Opaque ids keep their case: {@code 00uAbC} and {@code 00uabc} may be two
	 * people.
	 */
	@ParameterizedTest
	@CsvSource({"00uAbC123, 00uAbC123", "svc-Deploy, svc-Deploy", "' ', ' '"})
	void anythingThatIsNotAnEmailIsLeftAlone(String identity, String canonical) {
		assertThat(Identities.canonical(identity)).isEqualTo(canonical);
		assertThat(Identities.canonical(null)).isNull();
	}

	/** Aliases are not folded: they are distinct identities. */
	@Test
	void plusTagsAndDotsAreDistinct() {
		assertThat(Identities.same("mallory+x@corp.example", "mallory@corp.example")).isFalse();
		assertThat(Identities.same("m.allory@corp.example", "mallory@corp.example")).isFalse();
		assertThat(Identities.same("Mallory@Corp.example", "mallory@corp.EXAMPLE")).isTrue();
		assertThat(Identities.same(null, "mallory@corp.example")).isFalse();
	}

	/** A lock or deny rule written in one spelling holds for every case variant. */
	@Test
	void locksAndSelectorsMatchEveryCaseVariant() {
		LockMatching.LockSubject subject = new LockMatching.LockSubject("mallory@corp.example", "n-1", Map.of(),
				Set.of(), "deploy", Set.of());
		ObjectNode lock = JSON.objectNode().put("identity", "Mallory@Corp.Example");
		ObjectNode locks = JSON.objectNode();
		locks.putArray("identities").add("bob@corp.example").add("MALLORY@corp.example");
		ObjectNode selector = JSON.objectNode();
		selector.putArray("identities").add("Mallory@CORP.example");

		assertThat(LockMatching.matches(lock, subject)).isTrue();
		assertThat(LockMatching.matches(locks, subject)).isTrue();
		assertThat(Selectors.identityMatches(selector, "mallory@corp.example", List.of())).isTrue();
		assertThat(Selectors.identityMatches(selector, "mallory+x@corp.example", List.of())).isFalse();
	}
}
