package io.sessionlayer.controlplane.ca.backend.aws;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import io.sessionlayer.controlplane.ca.backend.SilentEndpoint;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * A KMS endpoint that accepts the connection and never answers. The production
 * client gives up after its bounded attempts, inside
 * {@link AwsKmsSignerFactory#worstCase}.
 */
class AwsKmsSilentEndpointTest {

	private static final Duration TIMEOUT = Duration.ofSeconds(1);
	private static final String ACCOUNT = "000000000000";

	private String accessKeyId;
	private String secretAccessKey;

	// The factory takes credentials only from the SDK's default chain; system
	// properties are its first link. Any value will do: nothing answers.
	@BeforeEach
	void credentials() {
		accessKeyId = System.setProperty("aws.accessKeyId", "test");
		secretAccessKey = System.setProperty("aws.secretAccessKey", "test");
	}

	@AfterEach
	void restoreCredentials() {
		restore("aws.accessKeyId", accessKeyId);
		restore("aws.secretAccessKey", secretAccessKey);
	}

	private static void restore(String key, String value) {
		if (value == null) {
			System.clearProperty(key);
		} else {
			System.setProperty(key, value);
		}
	}

	@Test
	void aSignatureAgainstASilentEndpointFailsAsRetryableWithinTheBoundedAttempts() throws Exception {
		try (SilentEndpoint endpoint = new SilentEndpoint()) {
			AwsKmsProperties properties = new AwsKmsProperties();
			properties.setEnabled(true);
			properties.setRegion("us-east-1");
			properties.setAccountId(ACCOUNT);
			properties.setEndpointOverride("http://127.0.0.1:" + endpoint.port());
			properties.setAllowEndpointOverride(true);
			properties.setAllowInsecureEndpoint(true);
			properties.setTimeout(TIMEOUT);
			properties.validate();
			try (AwsKmsSignerFactory factory = new AwsKmsSignerFactory(properties)) {
				KmsSigner signer = factory.signerFor(KmsKeyArn.parse(
						"arn:aws:kms:us-east-1:" + ACCOUNT + ":key/1234abcd-12ab-34cd-56ef-1234567890ab",
						factory.anchor()), publicKey());

				// The first call pays for the SDK's lazy setup, which on a loaded machine can
				// take seconds; the bound is measured on the second.
				catchThrowable(() -> signer.signDigestDer(new byte[32]));
				int before = endpoint.connections();
				long started = System.nanoTime();
				Throwable thrown = catchThrowable(() -> signer.signDigestDer(new byte[32]));
				Duration took = Duration.ofNanos(System.nanoTime() - started);

				assertThat(thrown).isInstanceOf(AwsKmsSigner.KmsSigningException.class);
				assertThat(((AwsKmsSigner.KmsSigningException) thrown).retryable()).isTrue();
				assertThat(took).isGreaterThanOrEqualTo(TIMEOUT)
						.isLessThan(AwsKmsSignerFactory.worstCase(TIMEOUT).plusSeconds(2));
				assertThat(endpoint.connections() - before).as("one connection per attempt")
						.isEqualTo(AwsKmsSignerFactory.ATTEMPTS);
			}
		}
	}

	private static ECPublicKey publicKey() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp256r1"));
		return (ECPublicKey) generator.generateKeyPair().getPublic();
	}
}
