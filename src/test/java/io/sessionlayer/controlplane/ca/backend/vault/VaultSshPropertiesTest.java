package io.sessionlayer.controlplane.ca.backend.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Startup validation: a configuration that cannot reach or authenticate to
 * Vault fails the context, and no refusal message echoes a credential.
 */
class VaultSshPropertiesTest {

	private static final String TOKEN = "test-token.not-a-real-token-but-long-enough";

	private static VaultSshProperties withToken(String address) {
		VaultSshProperties properties = new VaultSshProperties();
		properties.setEnabled(true);
		properties.setAddress(address);
		properties.getAuth().setToken(TOKEN);
		return properties;
	}

	@Test
	void disabledIsNeverValidated() {
		assertThatCode(() -> new VaultSshProperties().validate()).doesNotThrowAnyException();
	}

	@Test
	void anHttpsAddressWithATokenIsValid() {
		VaultSshProperties properties = withToken("https://vault.example.internal:8200/");

		properties.validate();

		assertThat(properties.normalizedAddress()).hasToString("https://vault.example.internal:8200");
	}

	@Test
	void anAddressIsRequired() {
		assertThatThrownBy(() -> withToken(null).validate()).hasMessageContaining("address is required");
	}

	@Test
	void plaintextHttpRequiresTheExplicitDevFlag() {
		assertThatThrownBy(() -> withToken("http://127.0.0.1:8200").validate())
				.hasMessageContaining("allow-insecure-endpoint=true");

		VaultSshProperties allowed = withToken("http://127.0.0.1:8200");
		allowed.setAllowInsecureEndpoint(true);
		assertThatCode(allowed::validate).doesNotThrowAnyException();
	}

	@ParameterizedTest
	@ValueSource(strings = {"vault.example:8200", "ftp://vault.example", "https://vault.example/v1",
			"https://vault.example/?x=1", "https://vault.example/#f", "https://", "not a uri"})
	void anUnusableAddressIsRefused(String address) {
		assertThatThrownBy(() -> withToken(address).validate()).isInstanceOf(IllegalStateException.class);
	}

	@Test
	void anAddressCarryingCredentialsIsRefusedWithoutEchoingThem() {
		assertThatThrownBy(() -> withToken("https://admin:s3cr3t-pass@vault.example:8200").validate())
				.hasMessageContaining("userinfo").hasMessageNotContaining("s3cr3t-pass")
				.hasMessageNotContaining("admin");
	}

	@Test
	void aCaFileWithAnHttpAddressIsContradictory() {
		VaultSshProperties properties = withToken("http://127.0.0.1:8200");
		properties.setAllowInsecureEndpoint(true);
		properties.getTls().setCaFile("/etc/vault-ca.pem");

		assertThatThrownBy(properties::validate).hasMessageContaining("tls.ca-file");
	}

	@Test
	void theTimeoutMustBePositive() {
		VaultSshProperties properties = withToken("https://vault.example");
		properties.setTimeout(Duration.ZERO);

		assertThatThrownBy(properties::validate).hasMessageContaining("timeout");
	}

	@Test
	void theNamespaceIsNormalisedAndAllowListed() {
		VaultSshProperties properties = withToken("https://vault.example");
		properties.setNamespace("/admin/team-a/");
		properties.validate();
		assertThat(properties.normalizedNamespace()).isEqualTo("admin/team-a");

		properties.setNamespace("admin/../root");
		assertThatThrownBy(properties::validate).hasMessageContaining("namespace");
	}

	@Test
	void tokenAuthNeedsExactlyOneTokenSource() {
		VaultSshProperties none = withToken("https://vault.example");
		none.getAuth().setToken(null);
		assertThatThrownBy(none::validate).hasMessageContaining("exactly one of");

		VaultSshProperties both = withToken("https://vault.example");
		both.getAuth().setTokenFile("/vault/secrets/token");
		assertThatThrownBy(both::validate).hasMessageContaining("exactly one of").hasMessageNotContaining(TOKEN);

		VaultSshProperties file = withToken("https://vault.example");
		file.getAuth().setToken(null);
		file.getAuth().setTokenFile("/vault/secrets/token");
		assertThatCode(file::validate).doesNotThrowAnyException();
	}

	@Test
	void appRoleNeedsARoleIdAndExactlyOneSecretIdSource() {
		VaultSshProperties properties = withToken("https://vault.example");
		properties.getAuth().setToken(null);
		properties.getAuth().setMethod(VaultSshProperties.AuthMethod.APPROLE);
		assertThatThrownBy(properties::validate).hasMessageContaining("role-id");

		properties.getAuth().getApprole().setRoleId("role-id-value");
		assertThatThrownBy(properties::validate).hasMessageContaining("secret-id");

		properties.getAuth().getApprole().setSecretId("secret-id-value");
		assertThatCode(properties::validate).doesNotThrowAnyException();

		properties.getAuth().getApprole().setSecretIdFile("/vault/secrets/secret-id");
		assertThatThrownBy(properties::validate).hasMessageContaining("exactly one of")
				.hasMessageNotContaining("secret-id-value");

		properties.getAuth().getApprole().setSecretIdFile(null);
		properties.getAuth().getApprole().setMount("../sys");
		assertThatThrownBy(properties::validate).hasMessageContaining("auth.approle.mount");
	}

	@Test
	void theUserCertKeyIdPatternIsValidatedEvenWhenTheBackendIsDisabled() {
		VaultSshProperties properties = new VaultSshProperties();
		properties.getUserCert().setKeyIdPattern("oidc-(.+)");

		assertThatThrownBy(properties::validate).hasMessageContaining("user-cert.key-id-pattern")
				.hasMessageContaining("anchored");

		properties.getUserCert().setKeyIdPattern("^oidc-(.+)$");
		assertThatCode(properties::validate).doesNotThrowAnyException();
	}

	@ParameterizedTest
	@ValueSource(strings = {"has space:", "tab\t", "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"})
	void anIdentityPrefixWithWhitespaceOrOverlongIsRefused(String prefix) {
		VaultSshProperties properties = new VaultSshProperties();
		properties.getUserCert().setIdentityPrefix(prefix);

		assertThatThrownBy(properties::validate).hasMessageContaining("identity-prefix");
	}

	/**
	 * A CR, LF or NUL in a credential would surface as a refused request header,
	 * and the JDK quotes the refused value in its message. Refused at startup,
	 * without echoing the value.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"tok\nen-with-newline", "tok\ren", "tok\u0000en", "tok en", "t\u00f6ken"})
	void aCredentialWithCharactersAVaultCredentialCannotHaveIsRefused(String value) {
		VaultSshProperties token = withToken("https://vault.example");
		token.getAuth().setToken(value);
		assertThatThrownBy(token::validate).hasMessageContaining("auth.token").hasMessageContaining("visible ASCII")
				.hasMessageNotContaining(value.trim());

		VaultSshProperties appRole = withToken("https://vault.example");
		appRole.getAuth().setToken(null);
		appRole.getAuth().setMethod(VaultSshProperties.AuthMethod.APPROLE);
		appRole.getAuth().getApprole().setRoleId("role-id-value");
		appRole.getAuth().getApprole().setSecretId(value);
		assertThatThrownBy(appRole::validate).hasMessageContaining("auth.approle.secret-id")
				.hasMessageNotContaining(value.trim());
	}

	@Test
	void mixingTheTwoMethodsIsRefused() {
		VaultSshProperties tokenWithAppRole = withToken("https://vault.example");
		tokenWithAppRole.getAuth().getApprole().setRoleId("role-id-value");
		assertThatThrownBy(tokenWithAppRole::validate).hasMessageContaining("auth.method=token");

		VaultSshProperties appRoleWithToken = withToken("https://vault.example");
		appRoleWithToken.getAuth().setMethod(VaultSshProperties.AuthMethod.APPROLE);
		appRoleWithToken.getAuth().getApprole().setRoleId("role-id-value");
		appRoleWithToken.getAuth().getApprole().setSecretId("secret-id-value");
		assertThatThrownBy(appRoleWithToken::validate).hasMessageContaining("auth.method=approle")
				.hasMessageNotContaining(TOKEN);
	}
}
