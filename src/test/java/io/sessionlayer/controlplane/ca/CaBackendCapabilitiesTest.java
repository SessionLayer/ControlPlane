package io.sessionlayer.controlplane.ca;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class CaBackendCapabilitiesTest {

	@ParameterizedTest
	@ValueSource(strings = {"local", "azure_keyvault", "aws_kms", "vault"})
	void everyBackendSignsTheDefaultAlgorithm(String backend) {
		assertThatCode(() -> CaBackendCapabilities.validate(backend, "ecdsa-p256")).doesNotThrowAnyException();
	}

	@Test
	void theCapabilityTableDescribesWhatEachBackendSigns() {
		assertThat(CaBackendCapabilities.forBackend("local").supports("ecdsa-p384")).isTrue();
		assertThat(CaBackendCapabilities.forBackend("local").supports("ecdsa-p521")).isTrue();
		for (String keyService : new String[]{"aws_kms", "azure_keyvault", "vault"}) {
			assertThat(CaBackendCapabilities.forBackend(keyService).supports("ecdsa-p256")).as(keyService).isTrue();
			assertThat(CaBackendCapabilities.forBackend(keyService).supports("ecdsa-p384")).as(keyService).isFalse();
			assertThat(CaBackendCapabilities.forBackend(keyService).supports("ecdsa-p521")).as(keyService).isFalse();
		}
	}

	/**
	 * FR-CA-4: a configuration requesting an algorithm its backend cannot produce
	 * is refused at validation, and the refusal says what the backend can do.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"ecdsa-p384", "ecdsa-p521", "ed25519", "rsa-2048", "rsa-4096"})
	void vaultRefusesEverythingButP256(String algorithm) {
		assertThatThrownBy(() -> CaBackendCapabilities.validate("vault", algorithm))
				.isInstanceOf(CaBackendCapabilities.AlgorithmNotSupported.class).hasMessageContaining("'vault'")
				.hasMessageContaining(algorithm).hasMessageContaining("it signs ecdsa-p256");
	}

	@Test
	void nonEcdsaAlgorithmsAreRejectedOnEveryBackend() {
		assertThatThrownBy(() -> CaBackendCapabilities.validate("local", "rsa-4096"))
				.isInstanceOf(CaBackendCapabilities.AlgorithmNotSupported.class);
		assertThatThrownBy(() -> CaBackendCapabilities.validate("local", "ed25519"))
				.isInstanceOf(CaBackendCapabilities.AlgorithmNotSupported.class);
		assertThatThrownBy(() -> CaBackendCapabilities.validate("azure_keyvault", "ed25519"))
				.isInstanceOf(CaBackendCapabilities.AlgorithmNotSupported.class);
		assertThatThrownBy(() -> CaBackendCapabilities.validate("azure_keyvault", "ecdsa-p384"))
				.isInstanceOf(CaBackendCapabilities.AlgorithmNotSupported.class);
		assertThatThrownBy(() -> CaBackendCapabilities.validate("aws_kms", "ed25519"))
				.isInstanceOf(CaBackendCapabilities.AlgorithmNotSupported.class);
		assertThatThrownBy(() -> CaBackendCapabilities.validate("aws_kms", "ecdsa-p384"))
				.isInstanceOf(CaBackendCapabilities.AlgorithmNotSupported.class);
	}

	/**
	 * An external CA signs nothing; its key may be on any curve the
	 * user-certificate verifier checks.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"ecdsa-p256", "ecdsa-p384", "ecdsa-p521"})
	void anExternalCaKeyMayBeOnAnyVerifiableCurve(String algorithm) {
		assertThatCode(() -> CaBackendCapabilities.validate(CaBackendCapabilities.EXTERNAL, algorithm))
				.doesNotThrowAnyException();
	}

	@Test
	void unknownBackendIsRejected() {
		assertThatThrownBy(() -> CaBackendCapabilities.validate("sqlite", "ecdsa-p256"))
				.isInstanceOf(IllegalArgumentException.class);
	}
}
