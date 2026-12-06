package io.sessionlayer.controlplane.ca.backend.azure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import io.sessionlayer.controlplane.ca.backend.SilentEndpoint;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import org.junit.jupiter.api.Test;

/**
 * A Key Vault that accepts the connection and never answers. The production
 * client gives up after its bounded attempts, inside
 * {@link AzureKeyVaultSignerFactory#worstCase}, and asks for nothing before the
 * signature itself: no key read.
 */
class AzureKeyVaultSilentVaultTest {

	private static final Duration TIMEOUT = Duration.ofSeconds(1);

	@Test
	void aSignatureAgainstASilentVaultFailsAsRetryableWithinTheBoundedAttempts() throws Exception {
		try (SilentEndpoint endpoint = new SilentEndpoint()) {
			AzureKeyVaultProperties properties = new AzureKeyVaultProperties();
			properties.setEnabled(true);
			properties.setVaultUri("https://localhost:" + endpoint.port());
			properties.setCredential(AzureKeyVaultProperties.Credential.MANAGED_IDENTITY);
			properties.setTimeout(TIMEOUT);
			properties.validate();
			AzureKeyVaultSignerFactory factory = new AzureKeyVaultSignerFactory(properties);
			KeyVaultKeyReference ref = KeyVaultKeyReference.parse(
					properties.getVaultUri() + "/keys/ssh-ca/0123456789abcdef0123456789abcdef", factory.vaultUri());
			KeyVaultSigner signer = factory.signerFor(ref, publicKey());

			// The first call pays for the SDK's lazy setup, which on a loaded machine can
			// take seconds; the bound is measured on the second.
			catchThrowable(() -> signer.signDigestP1363(new byte[32]));
			int before = endpoint.connections();
			long started = System.nanoTime();
			Throwable thrown = catchThrowable(() -> signer.signDigestP1363(new byte[32]));
			Duration took = Duration.ofNanos(System.nanoTime() - started);

			assertThat(thrown).isInstanceOf(AzureKeyVaultSigner.KeyVaultSigningException.class);
			assertThat(((AzureKeyVaultSigner.KeyVaultSigningException) thrown).retryable()).isTrue();
			assertThat(took).isGreaterThanOrEqualTo(TIMEOUT)
					.isLessThan(AzureKeyVaultSignerFactory.worstCase(TIMEOUT).plusSeconds(2));
			assertThat(endpoint.connections() - before).as("one connection per attempt, and none for a key read")
					.isEqualTo(AzureKeyVaultSignerFactory.ATTEMPTS);
		}
	}

	private static ECPublicKey publicKey() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		return (ECPublicKey) generator.generateKeyPair().getPublic();
	}
}
