package io.sessionlayer.controlplane.ca.backend.azure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sessionlayer.controlplane.ca.backend.azure.KeyVaultKeyReference.InvalidKeyReference;
import org.junit.jupiter.api.Test;

class KeyVaultKeyReferenceTest {

	private static final String ALLOWED = "https://myvault.vault.azure.net";

	/** A well-formed Key Vault version: 32 lowercase hex characters. */
	private static final String VERSION = "abcdef0123456789abcdef0123456789";

	@Test
	void parsesAWellFormedPinnedReference() {
		KeyVaultKeyReference ref = KeyVaultKeyReference.parse("https://myvault.vault.azure.net/keys/ssh-ca/" + VERSION,
				ALLOWED);

		assertThat(ref.vaultUrl()).isEqualTo("https://myvault.vault.azure.net");
		assertThat(ref.keyName()).isEqualTo("ssh-ca");
		assertThat(ref.keyVersion()).isEqualTo(VERSION);
		assertThat(ref.keyIdentifier()).isEqualTo("https://myvault.vault.azure.net/keys/ssh-ca/" + VERSION);
	}

	@Test
	void hostComparisonIsCaseInsensitive() {
		KeyVaultKeyReference ref = KeyVaultKeyReference.parse("https://MyVault.Vault.Azure.Net/keys/ssh-ca/" + VERSION,
				ALLOWED);

		assertThat(ref.keyName()).isEqualTo("ssh-ca");
	}

	@Test
	void anExplicitDefaultPortMatchesAConfiguredUriWithNoPort() {
		KeyVaultKeyReference ref = KeyVaultKeyReference
				.parse("https://myvault.vault.azure.net:443/keys/ssh-ca/" + VERSION, ALLOWED);
		assertThat(ref.keyName()).isEqualTo("ssh-ca");
	}

	@Test
	void aConfiguredUriWithAnExplicitDefaultPortMatchesAPortLessReference() {
		KeyVaultKeyReference ref = KeyVaultKeyReference.parse("https://myvault.vault.azure.net/keys/ssh-ca/" + VERSION,
				"https://myvault.vault.azure.net:443");
		assertThat(ref.keyName()).isEqualTo("ssh-ca");
	}

	/**
	 * The allow-list anchor is the AUTHORITY, not just the host: a real Azure vault
	 * is always on 443, so a host-only comparison would look right everywhere yet
	 * accept the same host on an attacker-controlled port.
	 */
	@Test
	void rejectsTheSameHostOnADifferentPort() {
		assertThatThrownBy(() -> KeyVaultKeyReference
				.parse("https://myvault.vault.azure.net:8443/keys/ssh-ca/" + VERSION, ALLOWED))
				.isInstanceOf(InvalidKeyReference.class).hasMessageContaining("only the configured vault is permitted");
	}

	@Test
	void rejectsANonHttpsUrl() {
		assertThatThrownBy(
				() -> KeyVaultKeyReference.parse("http://myvault.vault.azure.net/keys/ssh-ca/" + VERSION, ALLOWED))
				.isInstanceOf(InvalidKeyReference.class).hasMessageContaining("not a valid absolute HTTPS URL");
	}

	@Test
	void rejectsAnUnparseableUrl() {
		assertThatThrownBy(() -> KeyVaultKeyReference.parse("not a url at all", ALLOWED))
				.isInstanceOf(InvalidKeyReference.class).hasMessageContaining("not a valid absolute HTTPS URL");
	}

	@Test
	void rejectsARelativeReference() {
		assertThatThrownBy(() -> KeyVaultKeyReference.parse("/keys/ssh-ca/" + VERSION, ALLOWED))
				.isInstanceOf(InvalidKeyReference.class).hasMessageContaining("not a valid absolute HTTPS URL");
	}

	@Test
	void rejectsABlankReference() {
		assertThatThrownBy(() -> KeyVaultKeyReference.parse("", ALLOWED)).isInstanceOf(InvalidKeyReference.class);
		assertThatThrownBy(() -> KeyVaultKeyReference.parse(null, ALLOWED)).isInstanceOf(InvalidKeyReference.class);
	}

	/**
	 * Userinfo is never part of a real Key Vault identifier and is the shape that
	 * has fooled "starts with the trusted host" checks. Refused outright rather
	 * than trusted to parse the same everywhere this string travels.
	 */
	@Test
	void rejectsAKeyReferenceCarryingUserinfo() {
		assertThatThrownBy(() -> KeyVaultKeyReference
				.parse("https://evil@myvault.vault.azure.net/keys/ssh-ca/" + VERSION, ALLOWED))
				.isInstanceOf(InvalidKeyReference.class).hasMessageContaining("must not contain userinfo");
	}

	@Test
	void rejectsAKeyReferenceNamingADifferentVault() {
		assertThatThrownBy(() -> KeyVaultKeyReference
				.parse("https://attacker-vault.vault.azure.net/keys/ssh-ca/" + VERSION, ALLOWED))
				.isInstanceOf(InvalidKeyReference.class).hasMessageContaining("attacker-vault.vault.azure.net")
				.hasMessageContaining("only the configured vault is permitted");
	}

	@Test
	void rejectsAPathThatIsNotUnderKeys() {
		assertThatThrownBy(
				() -> KeyVaultKeyReference.parse("https://myvault.vault.azure.net/secrets/ssh-ca/" + VERSION, ALLOWED))
				.isInstanceOf(InvalidKeyReference.class).hasMessageContaining("not of the form /keys/{name}/{version}");
	}

	/**
	 * Pinning is mandatory: a version-less reference is refused, not defaulted.
	 * Distinct from {@link #rejectsAMalformedKeyVersion} (absent versus present but
	 * fake); the messages differ so the two stay distinguishable.
	 */
	@Test
	void rejectsAVersionLessReference() {
		assertThatThrownBy(() -> KeyVaultKeyReference.parse("https://myvault.vault.azure.net/keys/ssh-ca", ALLOWED))
				.isInstanceOf(InvalidKeyReference.class).hasMessageContaining("no key version")
				.hasMessageContaining("version-pinned");
	}

	/**
	 * A fourth segment that is not 32 lowercase hex characters is refused. Low
	 * severity (a bogus version already fails closed at adoption with a real 404),
	 * but it makes exact-version pinning true at parse time rather than merely
	 * documented.
	 */
	@Test
	void rejectsAMalformedKeyVersion() {
		assertThatThrownBy(() -> KeyVaultKeyReference.parse("https://myvault.vault.azure.net/keys/ssh-ca/v1", ALLOWED))
				.isInstanceOf(InvalidKeyReference.class).hasMessageContaining("invalid key version");
	}

	/**
	 * A control character surviving {@code java.net.URI}'s percent-decoding must
	 * not reach {@code
	 * ref.keyVersion()}. azure-core percent-encodes the path itself (so this is not
	 * request splitting), but the raw value would persist into
	 * {@code ca_config.key_reference} and any audit diff. The same allow-list that
	 * rejects {@code v1} rejects it: neither is 32 lowercase hex.
	 */
	@Test
	void rejectsAControlCharacterInTheKeyVersion() {
		assertThatThrownBy(() -> KeyVaultKeyReference
				.parse("https://myvault.vault.azure.net/keys/ssh-ca/abc%0d%0aX-Injected", ALLOWED))
				.isInstanceOf(InvalidKeyReference.class).hasMessageContaining("invalid key version");
	}

	@Test
	void rejectsAnEmptyKeyName() {
		assertThatThrownBy(
				() -> KeyVaultKeyReference.parse("https://myvault.vault.azure.net/keys//" + VERSION, ALLOWED))
				.isInstanceOf(InvalidKeyReference.class).hasMessageContaining("invalid key name");
	}

	@Test
	void rejectsTrailingExtraSegments() {
		assertThatThrownBy(() -> KeyVaultKeyReference
				.parse("https://myvault.vault.azure.net/keys/ssh-ca/" + VERSION + "/extra", ALLOWED))
				.isInstanceOf(InvalidKeyReference.class).hasMessageContaining("extra segments");
	}

	/**
	 * A traversal that grows the path is caught by the segment-count check; this
	 * pins the sneakier "../.." that collapses the count back to four and would
	 * pass as an ordinary name/version.
	 */
	@Test
	void rejectsPathTraversalDisguisedAsAnOrdinaryFourSegmentPath() {
		assertThatThrownBy(() -> KeyVaultKeyReference.parse("https://myvault.vault.azure.net/keys/../ssh-ca", ALLOWED))
				.isInstanceOf(InvalidKeyReference.class);
		assertThatThrownBy(() -> KeyVaultKeyReference.parse("https://myvault.vault.azure.net/keys/ssh-ca/..", ALLOWED))
				.isInstanceOf(InvalidKeyReference.class);
	}

	@Test
	void rejectsALongerTraversalSequenceInThePath() {
		assertThatThrownBy(() -> KeyVaultKeyReference
				.parse("https://myvault.vault.azure.net/keys/ssh-ca/" + VERSION + "/../../other", ALLOWED))
				.isInstanceOf(InvalidKeyReference.class);
	}

	@Test
	void aMisconfiguredAllowedVaultUriFailsClosedAsAConfigurationBugNotAKeyReferenceProblem() {
		assertThatThrownBy(
				() -> KeyVaultKeyReference.parse("https://myvault.vault.azure.net/keys/ssh-ca/" + VERSION, "not a uri"))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("sessionlayer.ca.azure.vault-uri");
	}
}
