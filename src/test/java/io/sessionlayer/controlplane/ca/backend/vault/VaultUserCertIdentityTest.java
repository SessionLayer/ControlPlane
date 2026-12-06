package io.sessionlayer.controlplane.ca.backend.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The key id of a certificate a user obtained from Vault names the token that
 * signed it, not a SessionLayer identity: an AppRole collapses every holder
 * into {@code approle}, and display names carry the auth mount. The operator
 * pattern decides which key ids map to which identity, and everything else
 * resolves to nothing.
 */
class VaultUserCertIdentityTest {

	private static VaultUserCertIdentity identity(String pattern, String prefix) {
		VaultSshProperties.UserCert settings = new VaultSshProperties.UserCert();
		settings.setKeyIdPattern(pattern);
		settings.setIdentityPrefix(prefix);
		return VaultUserCertIdentity.from(settings);
	}

	@Test
	void theIdentityIsTheCapture() {
		VaultUserCertIdentity.Mapping mapping = identity("^oidc-(.+)$", "").map("oidc-alice@corp");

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
		VaultUserCertIdentity.Mapping mapping = identity("^oidc-(.+)$", "").map(keyId);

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
		VaultUserCertIdentity.Mapping mapping = identity("^(.+)$", "").map(keyId);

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
		VaultUserCertIdentity unset = identity(null, "");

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
}
