package io.sessionlayer.controlplane.ca.backend.external;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sessionlayer.controlplane.ca.CaKeyProvisioner;
import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterial;
import io.sessionlayer.controlplane.usercert.KeyIdMapping;
import io.sessionlayer.controlplane.usercert.UserCertKeyIds;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Adopting an external CA reads nothing from anywhere: the key reference is the
 * key. What adoption decides is whether that key may back this kind, and
 * whether the Control Plane knows how to read the identities its certificates
 * carry.
 */
class ExternalCaProvisionerTest {

	private static final UserCertKeyIds CONFIGURED = new UserCertKeyIds(
			KeyIdMapping.of(KeyIdMapping.Source.VAULT, null, ""),
			KeyIdMapping.of(KeyIdMapping.Source.EXTERNAL, "^([^@\\s]+@corp\\.example)$", ""));

	private static ECPublicKey generate(CaKeyType keyType) throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec(keyType.jcaCurve()));
		return (ECPublicKey) generator.generateKeyPair().getPublic();
	}

	private static CaKeyProvisioner.Request request(String kind, String keyReference, String algorithm) {
		return new CaKeyProvisioner.Request(kind, kind + "-external", "incoming", keyReference, algorithm);
	}

	@Test
	void theUserCaPinsTheKeyWithNoPrivateHalf() throws Exception {
		ECPublicKey publicKey = generate(CaKeyType.ECDSA_NISTP384);
		String bare = SshEcdsaPublicKeys.toAuthorizedKey(publicKey, CaKeyType.ECDSA_NISTP384, null);

		CaKeyProvisioner.Provisioned provisioned = new ExternalCaProvisioner(CONFIGURED).provision(request("user",
				SshEcdsaPublicKeys.toAuthorizedKey(publicKey, CaKeyType.ECDSA_NISTP384, "step-ca"), null));

		CaConfig config = provisioned.config();
		assertThat(config.caKind()).isEqualTo("user");
		assertThat(config.backend()).isEqualTo("external");
		assertThat(config.keyReference()).as("the key alone, without the comment").isEqualTo(bare);
		assertThat(config.algorithm()).as("the key's own curve").isEqualTo("ecdsa-p384");
		assertThat(config.rotationState()).isEqualTo("incoming");
		CaKeyMaterial material = provisioned.material();
		assertThat(material.caConfigId()).isEqualTo(config.id());
		assertThat(material.keyLocation()).isEqualTo(CaKeyMaterial.EXTERNAL);
		assertThat(material.wrappedKey()).isNull();
		assertThat(material.kekReference()).isNull();
		assertThat(material.publicKey()).isEqualTo(publicKey.getEncoded());
		assertThat(material.keyType()).isEqualTo("ecdsa-sha2-nistp384");
	}

	@Test
	void aNamedAlgorithmThatIsTheKeysOwnCurveIsAccepted() throws Exception {
		String line = SshEcdsaPublicKeys.toAuthorizedKey(generate(CaKeyType.ECDSA_NISTP256), CaKeyType.ECDSA_NISTP256,
				null);

		assertThat(new ExternalCaProvisioner(CONFIGURED).provision(request("user", line, "ecdsa-p256")).config()
				.algorithm()).isEqualTo("ecdsa-p256");
	}

	@ParameterizedTest
	@ValueSource(strings = {"session", "host", "mtls"})
	void onlyTheUserCaCanBeExternal(String kind) throws Exception {
		String line = SshEcdsaPublicKeys.toAuthorizedKey(generate(CaKeyType.ECDSA_NISTP256), CaKeyType.ECDSA_NISTP256,
				null);

		assertThatThrownBy(() -> new ExternalCaProvisioner(CONFIGURED).provision(request(kind, line, null)))
				.isInstanceOf(CaKeyProvisioner.KeyRefused.class).hasMessageContaining("only the user CA");
	}

	@Test
	void withoutTheKeyIdPatternTheUserCaCannotMoveOntoAnExternalCa() throws Exception {
		UserCertKeyIds unset = new UserCertKeyIds(KeyIdMapping.of(KeyIdMapping.Source.VAULT, "^userpass-(.+)$", ""),
				KeyIdMapping.of(KeyIdMapping.Source.EXTERNAL, null, ""));
		String line = SshEcdsaPublicKeys.toAuthorizedKey(generate(CaKeyType.ECDSA_NISTP256), CaKeyType.ECDSA_NISTP256,
				null);

		assertThatThrownBy(() -> new ExternalCaProvisioner(unset).provision(request("user", line, null)))
				.isInstanceOf(CaKeyProvisioner.KeyRefused.class)
				.hasMessageContaining("sessionlayer.ca.external.user-cert.key-id-pattern");
	}

	@Test
	void anAlgorithmThatIsNotTheKeysCurveIsRefused() throws Exception {
		String line = SshEcdsaPublicKeys.toAuthorizedKey(generate(CaKeyType.ECDSA_NISTP256), CaKeyType.ECDSA_NISTP256,
				null);

		assertThatThrownBy(() -> new ExternalCaProvisioner(CONFIGURED).provision(request("user", line, "ecdsa-p384")))
				.isInstanceOf(CaKeyProvisioner.KeyRefused.class).hasMessageContaining("not ecdsa-p384");
	}

	@Test
	void aKeyThatIsNotAnEcdsaKeyLineIsRefused() {
		assertThatThrownBy(
				() -> new ExternalCaProvisioner(CONFIGURED).provision(request("user", "ssh-ed25519 AAAA", null)))
				.isInstanceOf(CaKeyProvisioner.KeyRefused.class).hasMessageContaining("must be ECDSA");
	}

	@Test
	void anExternalKeyHasNoContainerToClaim() {
		// The key claim alone binds it to the user kind: there is no mount or vault
		// whose other keys could be swapped in underneath it.
		assertThat(new ExternalCaProvisioner(CONFIGURED).keyContainer("ecdsa-sha2-nistp256 AAAA")).isEmpty();
	}
}
