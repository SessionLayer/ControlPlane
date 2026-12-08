package io.sessionlayer.controlplane.authz;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

class IdentitiesTest {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
	private static final IdentityMatching EMAIL = IdentityMatching.EMAIL;
	private static final IdentityMatching EXACT = IdentityMatching.EXACT;

	/** {@code é} is the decomposed spelling of {@code é}. */
	@ParameterizedTest
	@CsvSource({"Mallory@Corp.Example, mallory@corp.example", "MALLORY@CORP.EXAMPLE, mallory@corp.example",
			"mallory@corp.example, mallory@corp.example", "René@corp.example, rené@corp.example",
			"RENÉ@corp.example, rené@corp.example"})
	void anAcceptedEmailIsCaseFoldedAndComposed(String identity, String canonical) {
		assertThat(Identities.isAcceptableEmail(identity)).isTrue();
		assertThat(Identities.fold(identity)).isEqualTo(canonical);
		assertThat(Identities.fold(canonical)).isEqualTo(canonical);
	}

	/**
	 * Lower-casing İ decomposes it; the result is composed again, so it is stable,
	 * and it stays distinct from a dotless {@code i}.
	 */
	@Test
	void theFoldedFormIsAFixedPoint() {
		String once = Identities.fold("İnci@corp.example");
		assertThat(Identities.fold(once)).isEqualTo(once);
		assertThat(once).isNotEqualTo("inci@corp.example");
	}

	/**
	 * Refused, never folded. U+212A KELVIN SIGN would fold to ASCII {@code k} and
	 * become someone else's principal; the others are compatibility characters
	 * (Angstrom, Ohm, Greek question mark, varia, full width, a ligature, a
	 * titlecase digraph) or not identifier characters at all.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"Kate@corp.example", "Åsa@corp.example", "Ωmega@corp.example", "a;@corp.example",
			"a`@corp.example", "ｍallory@corp.example", "ﬁn@corp.example", "ǅok@corp.example", "mallory​@corp.example",
			"mal lory@corp.example", "mal\tlory@corp.example", "mallory@corp.example.", "mallory@@corp.example",
			"a@b@corp.example", "@corp.example", "mallory@", "mallory", "", "sa:mallory@corp.example",
			"SA:mallory@corp.example", "Sa:Admin@Corp.Example"})
	void anIdentityThatCouldPassForAnotherIsRefused(String email) {
		assertThat(Identities.isAcceptableEmail(email)).isFalse();
	}

	/**
	 * Every code point an email may carry folds to something that is still not
	 * ASCII, so no accepted non-ASCII spelling can ever share a principal with an
	 * ASCII address; and the fold is stable and stays acceptable.
	 */
	@Test
	void noAcceptedNonAsciiCodePointCollapsesToAscii() {
		int accepted = 0;
		for (int cp = 0x80; cp <= Character.MAX_CODE_POINT; cp++) {
			String email = "a" + Character.toString(cp) + "@corp.example";
			if (!Identities.isAcceptableEmail(email)) {
				continue;
			}
			accepted++;
			String folded = Identities.fold(email);
			assertThat(folded.chars().anyMatch(c -> c >= 0x80)).as("U+%04X", cp).isTrue();
			assertThat(Identities.fold(folded)).as("U+%04X", cp).isEqualTo(folded);
			assertThat(Identities.isAcceptableEmail(folded)).as("U+%04X", cp).isTrue();
		}
		assertThat(accepted).isGreaterThan(100_000);
		for (int asciiCollider : new int[]{0x212A, 0x037E, 0x1FEF}) {
			assertThat(Identities.isAcceptableEmail("a" + Character.toString(asciiCollider) + "@corp.example"))
					.isFalse();
		}
	}

	/**
	 * Opaque ids keep their case: {@code 00uAbC} and {@code 00uabc} may be two
	 * people. The service-account namespace is never folded.
	 */
	@ParameterizedTest
	@CsvSource({"00uAbC123, 00uAbC123", "svc-Deploy, svc-Deploy", "' ', ' '", "sa:Bot@Corp, sa:Bot@Corp"})
	void anythingThatIsNotAPersonsEmailIsLeftAlone(String identity, String unchanged) {
		assertThat(Identities.fold(identity)).isEqualTo(unchanged);
		assertThat(Identities.fold(null)).isNull();
	}

	/** Aliases are not folded: they are distinct identities. */
	@Test
	void plusTagsAndDotsAreDistinct() {
		assertThat(EMAIL.mayBe("mallory+x@corp.example", "mallory@corp.example")).isFalse();
		assertThat(EMAIL.mayBe("m.allory@corp.example", "mallory@corp.example")).isFalse();
		assertThat(EMAIL.mayBe("Mallory@Corp.example", "mallory@corp.EXAMPLE")).isTrue();
		assertThat(EMAIL.mayBe(null, "mallory@corp.example")).isFalse();
		assertThat(EMAIL.names(null, "mallory@corp.example")).isFalse();
	}

	/**
	 * A grant names a person in any spelling, but never folds the principal, and
	 * never folds a value that could not have signed in.
	 */
	@Test
	void aGrantNamesThePersonButNeverWidensToAnotherPrincipal() {
		assertThat(EMAIL.names("Mallory@Corp.Example", "mallory@corp.example")).isTrue();
		assertThat(EMAIL.names("Kate@corp.example", "kate@corp.example")).isFalse();
		// A principal compared exactly (the Basic username) gains nothing from a fold.
		assertThat(EMAIL.names("admin@corp.example", "Admin@corp.example")).isFalse();
		assertThat(EMAIL.names("Admin@corp.example", "Admin@corp.example")).isTrue();
	}

	/** A restriction may only widen: the KELVIN spelling still locks kate. */
	@Test
	void aRestrictionCoversEverySpellingThatMayBeThePerson() {
		assertThat(EMAIL.mayBe("Kate@corp.example", "kate@corp.example")).isTrue();
		assertThat(EMAIL.mayBe("bob@corp.example", "Bob@Corp.Example")).isTrue();
	}

	/**
	 * However a service account is named, its principal is never a person's, in
	 * either mode and in either direction.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"admin@corp.example", "Admin@Corp.Example", "ADMIN@CORP.EXAMPLE", "admin@corp.example."})
	void aServiceAccountNamedLikeAPersonIsNeverThatPerson(String accountName) {
		String machine = Identities.serviceAccount(accountName);
		for (IdentityMatching mode : IdentityMatching.values()) {
			assertThat(mode.names("admin@corp.example", machine)).isFalse();
			assertThat(mode.mayBe("admin@corp.example", machine)).isFalse();
			assertThat(mode.names(machine, "admin@corp.example")).isFalse();
			assertThat(mode.canonical(machine)).isEqualTo(machine);
		}
		assertThat(Identities.isReserved(machine)).isTrue();
		assertThat(EMAIL.names(machine, machine)).isTrue();
		assertThat(EMAIL.names("SA:" + accountName, machine)).isFalse();
	}

	/**
	 * With {@code identity-claim} other than email, identities are opaque:
	 * {@code Kerberos@REALM} and {@code kerberos@REALM} may be two principals.
	 */
	@Test
	void anOpaqueIdentityClaimComparesExactly() {
		assertThat(IdentityMatching.forIdentityClaim("email")).isEqualTo(EMAIL);
		assertThat(IdentityMatching.forIdentityClaim("sub")).isEqualTo(EXACT);
		assertThat(IdentityMatching.forIdentityClaim("upn")).isEqualTo(EXACT);
		assertThat(EXACT.canonical("Kerberos@REALM")).isEqualTo("Kerberos@REALM");
		assertThat(EXACT.names("Kerberos@REALM", "kerberos@REALM")).isFalse();
		assertThat(EXACT.mayBe("Kerberos@REALM", "kerberos@REALM")).isFalse();
		assertThat(EXACT.names("Kerberos@REALM", "Kerberos@REALM")).isTrue();
		assertThat(EXACT.spellings("Kerberos@REALM")).containsExactly("Kerberos@REALM");
	}

	/**
	 * Every identity a credential names (a user certificate's key id, a pin, an
	 * OTP, the Authorize request) is held to the sign-in rules before any fold.
	 */
	@Test
	void anIdentityIsRefusedBeforeItIsFolded() {
		assertThat(EMAIL.refusal("kate@corp.example", false)).isNull();
		assertThat(EMAIL.refusal("Kate@Corp.Example", false)).isNull();
		assertThat(EMAIL.refusal("deploy-bot", false)).isNull();
		assertThat(EMAIL.refusal("\u212Aate@corp.example", true)).isEqualTo(IdentityMatching.NOT_ACCEPTED);
		assertThat(EMAIL.refusal("kate@corp.example.", true)).isEqualTo(IdentityMatching.NOT_ACCEPTED);
		assertThat(EMAIL.refusal(" ", true)).isEqualTo(IdentityMatching.NOT_ACCEPTED);
		// A service account only from a source that may name one, and only as
		// sa:<name>.
		assertThat(EMAIL.refusal("sa:deploy-bot", true)).isNull();
		assertThat(EMAIL.refusal("sa:deploy-bot", false)).isEqualTo(IdentityMatching.SERVICE_ACCOUNT_NOT_ALLOWED);
		assertThat(EMAIL.refusal("SA:deploy-bot", false)).isEqualTo(IdentityMatching.SERVICE_ACCOUNT_NOT_ALLOWED);
		assertThat(EMAIL.refusal("SA:deploy-bot", true)).isEqualTo(IdentityMatching.NOT_ACCEPTED);
		assertThat(EMAIL.refusal("sa:", true)).isEqualTo(IdentityMatching.NOT_ACCEPTED);
		// An opaque claim is not an email, but the namespace still holds.
		assertThat(EXACT.refusal("\u212Aate@REALM", false)).isNull();
		assertThat(EXACT.refusal("sa:deploy-bot", false)).isEqualTo(IdentityMatching.SERVICE_ACCOUNT_NOT_ALLOWED);
	}

	/**
	 * The prefix is ours, so it has one spelling in either mode; the name is kept.
	 */
	@Test
	void theServiceAccountPrefixHasOneSpelling() {
		for (IdentityMatching mode : IdentityMatching.values()) {
			assertThat(mode.canonical("SA:Deploy-Bot")).isEqualTo("sa:Deploy-Bot");
			assertThat(mode.canonical("sa:Deploy-Bot")).isEqualTo("sa:Deploy-Bot");
			assertThat(mode.mayBe("SA:Deploy-Bot", "sa:Deploy-Bot")).isTrue();
			assertThat(mode.mayBe("sa:deploy-bot", "sa:Deploy-Bot")).isFalse();
			assertThat(mode.names("SA:Deploy-Bot", "sa:Deploy-Bot")).isFalse();
		}
	}

	/** A search finds a person's canonical rows and an exactly-stored actor. */
	@Test
	void aSearchCoversTheTypedAndTheCanonicalSpelling() {
		assertThat(EMAIL.spellings("Mallory@Corp.Example")).containsExactly("Mallory@Corp.Example",
				"mallory@corp.example");
		assertThat(EMAIL.spellings("mallory@corp.example")).containsExactly("mallory@corp.example");
		assertThat(EMAIL.spellings("sa:Bot")).containsExactly("sa:Bot");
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

		assertThat(LockMatching.matches(lock, subject, EMAIL)).isTrue();
		assertThat(LockMatching.matches(locks, subject, EMAIL)).isTrue();
		assertThat(LockMatching.matches(lock, subject, EXACT)).isFalse();
		assertThat(Selectors.identityMatches(selector, "mallory@corp.example", List.of(), EMAIL::names)).isTrue();
		assertThat(Selectors.identityMatches(selector, "mallory+x@corp.example", List.of(), EMAIL::names)).isFalse();
		assertThat(Selectors.identityMatches(selector, "mallory@corp.example", List.of(), EXACT::names)).isFalse();
	}

	@ParameterizedTest
	@ValueSource(strings = {"ops-team_2", "alice@corp.example", "sa:deploy", "jos\u00e9", "\u00e9quipe"})
	void anIdentifierOfAllowedCodePointsIsAnIdentifierWhateverItsShape(String value) {
		assertThat(Identities.isIdentifier(value)).isTrue();
	}

	@ParameterizedTest
	@ValueSource(strings = {"", "ops team", "ops\u0007", "ops\u202Eevil", "ops\u200B", "ops\u00AD", "\uFF4Fps",
			"\u212Aelvin", "line\nbreak"})
	void aSpaceControlFormatBidiOrCompatibilityCodePointIsNoIdentifier(String value) {
		assertThat(Identities.isIdentifier(value)).isFalse();
		assertThat(Identities.isIdentifier(null)).isFalse();
	}
}
