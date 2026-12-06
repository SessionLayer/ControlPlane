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
 * The local KMS the {@code aws_kms} integration tests run against: local-kms,
 * which generates real asymmetric keys and produces real ECDSA signatures over
 * the real AWS protocol, so those tests exercise the genuine SDK path - SigV4
 * request signing, endpoint resolution, the credential chain, DER response
 * handling - rather than a double of the {@link KmsSigner} seam.
 *
 * <p>
 * One fidelity gap matters when reading a test that works around it: local-kms
 * evaluates no IAM policy and checks no request signature, so a request
 * carrying invalid credentials is served exactly as a valid one is and a
 * rejected credential cannot originate here. Everything the tests do rely on
 * matches AWS: a DER {@code SEQUENCE} from {@code Sign} over a
 * {@code DIGEST}-type message, the full key ARN echoed as {@code KeyId} by both
 * {@code Sign} and {@code GetPublicKey}, {@code KeySpec} and
 * {@code SigningAlgorithms} in {@code GetPublicKey}, {@code DisabledException}
 * for a disabled key (from {@code GetPublicKey} as well as {@code Sign}),
 * {@code KMSInvalidStateException} for one pending deletion,
 * {@code InvalidKeyUsageException} for an algorithm the key does not offer, and
 * alias resolution.
 */
public final class LocalKms {

	/** Every ARN this KMS issues is under this account. */
	public static final String ACCOUNT_ID = "000000000000";

	private static final String REGION = "us-east-1";
	private static final int PORT = 8080;

	// local-kms checks no signature, so any credential will do; these only have to
	// be present for the SDK to sign at all.
	private static final String ACCESS_KEY = "test";
	private static final String SECRET_KEY = "test";

	@SuppressWarnings("resource")
	private static final GenericContainer<?> CONTAINER = new GenericContainer<>(
			DockerImageName.parse(TestImages.LOCAL_KMS))
			// The image defaults to account 111122223333 and eu-west-2. The account has
			// to differ from the foreign one AwsKmsRotationIT names, and the region has
			// to be the one the clients below sign for, since ARNs carry both.
			.withEnv("KMS_ACCOUNT_ID", ACCOUNT_ID).withEnv("KMS_REGION", REGION).withExposedPorts(PORT)
			// Any request reaching the server gets an answer; a GET is refused as 405.
			.waitingFor(Wait.forHttp("/").forPort(PORT).forStatusCode(405));

	private static final KmsClient ADMIN;

	static {
		CONTAINER.start();
		// AwsKmsSignerFactory builds a DefaultCredentialsProvider and exposes no seam
		// for credentials, deliberately. System properties are that chain's first
		// link, so this is how the fixture's credentials reach the production
		// factory: through the real chain rather than around it.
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
	 * Key administration - {@code CreateKey}, {@code DisableKey},
	 * {@code CreateAlias} - which is fixture setup, not a path the Control Plane
	 * has or wants: its documented IAM surface is {@code kms:Sign} plus
	 * {@code kms:GetPublicKey} on one key.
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
