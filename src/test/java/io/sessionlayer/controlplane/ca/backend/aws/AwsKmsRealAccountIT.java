package io.sessionlayer.controlplane.ca.backend.aws;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.sign.EcdsaSignatures;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * The same seam against a real AWS account, run by hand:
 *
 * <pre>
 * export SESSIONLAYER_AWS_KMS_KEY_ARN=arn:aws:kms:eu-west-1:111122223333:key/&lt;key-id&gt;
 * ./mvnw -B -ntp verify -Preal-cloud -Dtest=none -Dsurefire.failIfNoSpecifiedTests=false
 * </pre>
 *
 * Tagged {@code real-cloud}: the default {@code verify} leaves it out, so it is
 * neither run nor counted as skipped, and the {@code real-cloud} profile runs
 * the real-cloud tests and nothing else. Asking for the profile is asking for
 * this test, so a missing or malformed key ARN fails it rather than skipping
 * it. Running it alone also matters for another reason: the {@link LocalKms}
 * fixture the other KMS tests share installs its placeholder credentials into
 * this JVM's system properties, which are the first link of the default chain
 * and would shadow the operator's.
 *
 * <p>
 * The key must be {@code ECC_NIST_P256} with {@code SIGN_VERIFY} usage.
 * Credentials come from the SDK's default chain - environment, profile, web
 * identity or instance role, whichever the caller already has. The permissions
 * needed are the two actions this seam ever performs, on the one key:
 *
 * <pre>
 * {
 *   "Version": "2012-10-17",
 *   "Statement": [
 *     {
 *       "Effect": "Allow",
 *       "Action": ["kms:Sign", "kms:GetPublicKey"],
 *       "Resource": "arn:aws:kms:eu-west-1:111122223333:key/&lt;key-id&gt;"
 *     }
 *   ]
 * }
 * </pre>
 */
@Tag("real-cloud")
class AwsKmsRealAccountIT {

	private static final String KEY_ARN_ENV = "SESSIONLAYER_AWS_KMS_KEY_ARN";

	/** {@code arn:<partition>:kms:<region>:<account-id>:key/<key-id>}. */
	private static final int PARTITION = 1;
	private static final int REGION = 3;
	private static final int ACCOUNT_ID = 4;

	@Test
	void realKmsResolvesTheKeyAndSignsADigestThatVerifiesAgainstIt() throws Exception {
		String keyArn = System.getenv(KEY_ARN_ENV);
		assertThat(keyArn).as(KEY_ARN_ENV + " must name the KMS key this real-cloud test signs with").isNotBlank();

		try (AwsKmsSignerFactory factory = new AwsKmsSignerFactory(propertiesAnchoredOn(keyArn))) {
			KmsKeyArn key = KmsKeyArn.parse(keyArn, factory.anchor());
			ECPublicKey publicKey = factory.fetchPublicKey(key);
			byte[] digest = MessageDigest.getInstance("SHA-256")
					.digest("sessionlayer-real-account".getBytes(StandardCharsets.UTF_8));

			byte[] signature = factory.signerFor(key, publicKey).signDigestDer(digest);

			assertThat(signature[0]).isEqualTo((byte) 0x30);
			assertThat(EcdsaSignatures.fromDer(signature)).isNotNull();
			Signature verifier = Signature.getInstance("NONEwithECDSA");
			verifier.initVerify(publicKey);
			verifier.update(digest);
			assertThat(verifier.verify(signature)).isTrue();
			assertThat(new KmsCaBackend(CaKeyType.ECDSA_NISTP256, factory.signerFor(key, publicKey))
					.sign("real-account-to-be-signed".getBytes(StandardCharsets.UTF_8))).isNotNull();
		}
	}

	private static AwsKmsProperties propertiesAnchoredOn(String keyArn) {
		String[] fields = keyArn.split(":", -1);
		assertThat(fields).as(KEY_ARN_ENV + " must be a full KMS key ARN").hasSize(6);
		AwsKmsProperties properties = new AwsKmsProperties();
		properties.setEnabled(true);
		properties.setPartition(fields[PARTITION]);
		properties.setRegion(fields[REGION]);
		properties.setAccountId(fields[ACCOUNT_ID]);
		properties.validate();
		return properties;
	}
}
