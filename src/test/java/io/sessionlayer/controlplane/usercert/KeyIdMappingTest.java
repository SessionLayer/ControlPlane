package io.sessionlayer.controlplane.usercert;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sessionlayer.controlplane.usercert.KeyIdMapping.Source;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The key id of a certificate from a CA the Control Plane does not sign through
 * names whatever that CA's configuration put there, not a SessionLayer
 * identity: an AppRole collapses every holder into {@code approle}, and Vault
 * display names carry the auth mount. The operator pattern decides which key
 * ids map to which identity, and everything else resolves to nothing.
 */
class KeyIdMappingTest {

	private static KeyIdMapping identity(String pattern, String prefix) {
		return KeyIdMapping.of(Source.VAULT, pattern, prefix);
	}

	@Test
	void theIdentityIsTheCapture() {
		KeyIdMapping.Mapping mapping = identity("^oidc-(.+)$", "").map("oidc-alice@corp");

		assertThat(mapping.mapped()).isTrue();
		assertThat(mapping.identity()).isEqualTo("alice@corp");
	}

	@Test
	void theConfiguredPrefixIsPrependedToTheCapture() {
		assertThat(identity("^userpass-(.+)$", "vault:").map("userpass-bob").identity()).isEqualTo("vault:bob");
	}

	@ParameterizedTest
	@ValueSource(strings = {"userpass-alice", "token-oidc-alice", "oidc-", "xoidc-alice", "oidc-alice\nroot", ""})
	void aKeyIdTheOperatorPatternDoesNotAdmitResolvesToNothing(String keyId) {
		KeyIdMapping.Mapping mapping = identity("^oidc-(.+)$", "").map(keyId);

		assertThat(mapping.mapped()).as(keyId).isFalse();
		assertThat(mapping.refusal()).isEqualTo("vault_key_id_unmapped");
	}

	/**
	 * One AppRole, many humans: every certificate any of them signs carries the key
	 * id {@code approle}. Refused even under a pattern that would admit it.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"approle", "APPROLE", "token", "root",
			"vault-userpass-alice-9af82eb5a81d398391ab3c2d1df4ff37246a853c6dc1cec073c8d371be8cd7d0"})
	void aGenericKeyIdIsRefusedWhateverThePattern(String keyId) {
		KeyIdMapping.Mapping mapping = identity("^(.+)$", "").map(keyId);

		assertThat(mapping.mapped()).as(keyId).isFalse();
		assertThat(mapping.refusal()).isEqualTo("vault_key_id_generic");
	}

	@ParameterizedTest
	@ValueSource(strings = {"svc-approle", "svc-token", "svc-vault-x"})
	void aGenericCaptureIsRefused(String keyId) {
		assertThat(identity("^svc-(.+)$", "").map(keyId).refusal()).isEqualTo("vault_key_id_generic");
	}

	@Test
	void anEmptyCaptureIsRefused() {
		assertThat(identity("^oidc-(.*)$", "").map("oidc-").refusal()).isEqualTo("vault_key_id_unmapped");
	}

	@Test
	void withNoPatternNothingResolves() {
		KeyIdMapping unset = identity(null, "");

		assertThat(unset.configured()).isFalse();
		assertThat(unset.map("oidc-alice@corp").refusal()).isEqualTo("vault_key_id_pattern_unset");
	}

	@Test
	void anOverlongKeyIdIsRefusedWithoutMatching() {
		assertThat(identity("^(.+)$", "").map("a".repeat(2000)).mapped()).isFalse();
	}

	@ParameterizedTest
	@ValueSource(strings = {"oidc-(.+)", "^oidc-(.+)", "oidc-(.+)$", "^oidc-(.+)\\$"})
	void anUnanchoredPatternIsRefused(String pattern) {
		assertThatThrownBy(() -> identity(pattern, "")).isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("anchored");
	}

	@ParameterizedTest
	@ValueSource(strings = {"^oidc-.+$", "^(oidc)-(.+)$", "^(?:oidc)-.+$"})
	void aPatternWithoutExactlyOneCaptureGroupIsRefused(String pattern) {
		assertThatThrownBy(() -> identity(pattern, "")).isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("exactly one capture group");
	}

	@Test
	void aNonCapturingGroupBesideTheCaptureIsAccepted() {
		assertThat(identity("^(?:oidc|okta)-(.+)$", "").map("okta-carol").identity()).isEqualTo("carol");
	}

	@Test
	void anInvalidPatternIsRefused() {
		assertThatThrownBy(() -> identity("^oidc-((.+)$", "")).isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("not a valid regular expression");
	}

	@ParameterizedTest
	@ValueSource(strings = {"has space", "tab\t", "nul\u0000"})
	void aPrefixWithWhitespaceOrControlCharactersIsRefused(String prefix) {
		assertThatThrownBy(() -> identity("^(.+)$", prefix)).isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("sessionlayer.ca.vault.user-cert.identity-prefix");
	}

	@Test
	void anOverlongPrefixIsRefused() {
		assertThat(identity("^(.+)$", "x".repeat(64)).map("alice").identity()).isEqualTo("x".repeat(64) + "alice");
		assertThatThrownBy(() -> identity("^(.+)$", "x".repeat(65))).isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("at most 64 characters");
	}

	// An external CA's key ids go through their own pattern, named by their own
	// properties, and are refused with their own reasons, so the audit log tells
	// the two sources apart.

	@Test
	void anExternalCasKeyIdIsTheCaptureOfTheExternalPattern() {
		KeyIdMapping external = KeyIdMapping.of(Source.EXTERNAL, "^([^@\\s]+@corp\\.example)$", "");

		assertThat(external.map("alice@corp.example").identity()).isEqualTo("alice@corp.example");
		assertThat(external.map("alice@evil.example").refusal()).isEqualTo("external_key_id_unmapped");
		assertThat(external.map("approle").refusal()).isEqualTo("external_key_id_generic");
		assertThat(KeyIdMapping.of(Source.EXTERNAL, null, "").map("alice@corp.example").refusal())
				.isEqualTo("external_key_id_pattern_unset");
	}

	@ParameterizedTest
	@EnumSource(Source.class)
	void aBadSettingNamesTheSourcesOwnProperty(Source source) {
		String properties = source == Source.VAULT
				? "sessionlayer.ca.vault.user-cert."
				: "sessionlayer.ca.external.user-cert.";

		assertThatThrownBy(() -> KeyIdMapping.of(source, "oidc-(.+)", ""))
				.hasMessageStartingWith(properties + "key-id-pattern");
		assertThatThrownBy(() -> KeyIdMapping.of(source, "^(.+)$", "a b"))
				.hasMessageStartingWith(properties + "identity-prefix");
		assertThat(KeyIdMapping.of(source, null, "").patternProperty()).isEqualTo(properties + "key-id-pattern");
	}
}
