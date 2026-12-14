package io.sessionlayer.controlplane.ca.backend.aws;

import io.sessionlayer.controlplane.support.TestImages;
import java.net.URI;
import java.util.UUID;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.DockerImageName;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.CreateKeyRequest;
import software.amazon.awssdk.services.kms.model.KeySpec;
import software.amazon.awssdk.services.kms.model.KeyUsageType;

/**
 * local-kms generates real asymmetric keys and real ECDSA signatures over the
 * real AWS protocol, so the {@code aws_kms} integration tests exercise the
 * genuine SDK path (SigV4, endpoint resolution, credential chain, DER handling)
 * rather than a double of the {@link KmsSigner} seam.
 *
 * <p>
 * One fidelity gap matters: local-kms evaluates no IAM policy and checks no
 * request signature, so a rejected credential cannot originate here. The rest
 * matches AWS: a DER {@code SEQUENCE} from {@code Sign} over a {@code DIGEST}
 * message, the full key ARN echoed as {@code KeyId} by {@code
 * Sign} and {@code GetPublicKey}, {@code KeySpec} and {@code SigningAlgorithms}
 * in {@code
 * GetPublicKey}, {@code DisabledException} for a disabled key,
 * {@code KMSInvalidStateException} for one pending deletion,
 * {@code InvalidKeyUsageException} for an algorithm the key does not offer, and
 * alias resolution.
 */
public final class LocalKms {

	public static final String ACCOUNT_ID = "000000000000";

	private static final String REGION = "us-east-1";
	private static final int PORT = 8080;

	// local-kms checks no signature; credentials only have to be present for the
	// SDK to sign.
	private static final String ACCESS_KEY = "test";
	private static final String SECRET_KEY = "test";

	@SuppressWarnings("resource")
	private static final GenericContainer<?> CONTAINER = new GenericContainer<>(
			DockerImageName.parse(TestImages.LOCAL_KMS))
			// The image defaults to account 111122223333 and eu-west-2. The account must
			// differ
			// from the foreign one AwsKmsRotationIT names, and the region must be the one
			// the
			// clients sign for, since ARNs carry both.
			.withEnv("KMS_ACCOUNT_ID", ACCOUNT_ID).withEnv("KMS_REGION", REGION).withExposedPorts(PORT)
			// Any request reaching the server gets an answer; a GET is refused as 405.
			.waitingFor(Wait.forHttp("/").forPort(PORT).forStatusCode(405));

	private static final KmsClient ADMIN;

	static {
		CONTAINER.start();
		// The factory exposes no credentials seam, deliberately. System properties are
		// the default
		// chain's first link, so the fixture's credentials reach the production factory
		// through the
		// real chain.
		System.setProperty("aws.accessKeyId", ACCESS_KEY);
		System.setProperty("aws.secretAccessKey", SECRET_KEY);
		ADMIN = KmsClient.builder().region(Region.of(REGION)).endpointOverride(endpoint()).credentialsProvider(
				StaticCredentialsProvider.create(AwsBasicCredentials.create(ACCESS_KEY, SECRET_KEY))).build();
	}

	private LocalKms() {
	}

	public static URI endpoint() {
		return URI.create("http://" + CONTAINER.getHost() + ":" + CONTAINER.getMappedPort(PORT));
	}

	public static String region() {
		return REGION;
	}

	/**
	 * Key administration is fixture setup, not a Control Plane path: its documented
	 * IAM surface is {@code kms:Sign} plus {@code kms:GetPublicKey} on one key.
	 */
	public static KmsClient admin() {
		return ADMIN;
	}

	public static String createSigningKey() {
		return createKey(KeySpec.ECC_NIST_P256);
	}

	public static String createKey(KeySpec keySpec) {
		return ADMIN.createKey(CreateKeyRequest.builder().keySpec(keySpec).keyUsage(KeyUsageType.SIGN_VERIFY).build())
				.keyMetadata().arn();
	}

	public static void disable(String keyArn) {
		ADMIN.disableKey(request -> request.keyId(keyArn));
	}

	public static void scheduleDeletion(String keyArn) {
		ADMIN.scheduleKeyDeletion(request -> request.keyId(keyArn).pendingWindowInDays(7));
	}

	public static String createAlias(String keyArn) {
		String alias = "alias/session-ca-" + UUID.randomUUID();
		ADMIN.createAlias(request -> request.aliasName(alias).targetKeyId(keyArn));
		return alias;
	}

	public static AwsKmsProperties properties() {
		return propertiesFor(endpoint().toString());
	}

	public static AwsKmsProperties propertiesFor(String endpointOverride) {
		AwsKmsProperties properties = new AwsKmsProperties();
		properties.setEnabled(true);
		properties.setRegion(region());
		properties.setAccountId(ACCOUNT_ID);
		properties.setEndpointOverride(endpointOverride);
		properties.setAllowEndpointOverride(true);
		properties.setAllowInsecureEndpoint(true);
		properties.validate();
		return properties;
	}
}
