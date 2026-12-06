package io.sessionlayer.controlplane.recording;

import io.sessionlayer.controlplane.support.TestImages;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;

/**
 * The WORM object store the recording integration tests run against: SeaweedFS
 * behind its S3 gateway. It implements the S3 Object Lock behaviour
 * {@link WormObjectStore} depends on - a bucket created with object lock (and
 * so with versioning), a presigned PUT whose {@code x-amz-object-lock-*}
 * headers are part of the signature, a GOVERNANCE version that only a delete
 * carrying {@code BypassGovernanceRetention} removes, and a COMPLIANCE version
 * that nothing removes before its retain-until date.
 *
 * <p>
 * One identity is configured, and both the Control Plane and the tests' own
 * admin client use it, as both used the store's root credential before. Its
 * {@code Admin} action grants {@code s3:BypassGovernanceRetention}, which the
 * Control Plane's erase path sends on every version delete. No test relies on a
 * weaker identity: the COMPLIANCE refusals they assert hold for an
 * administrator too.
 *
 * <p>
 * One container serves every recording test class in the JVM, each class in a
 * bucket of its own.
 */
public final class SeaweedFsS3 {

	public static final String ACCESS_KEY = "sessionlayer";
	public static final String SECRET_KEY = "sessionlayer-dev-secret";
	public static final String REGION = "us-east-1";

	private static final int S3_PORT = 8333;
	private static final String IDENTITIES_PATH = "/etc/s3.json";

	private static final String IDENTITIES = """
			{"identities": [{"name": "sessionlayer",
			  "credentials": [{"accessKey": "%s", "secretKey": "%s"}],
			  "actions": ["Admin", "Read", "Write", "List", "Tagging"]}]}
			""".formatted(ACCESS_KEY, SECRET_KEY);

	// Every bucket is a SeaweedFS collection, and its first write grows seven
	// volumes for it. Small volumes keep that cheap on a CI runner's disk, and the
	// cap leaves room for several buckets: at 20, a fourth bucket's first write
	// already fails for want of a volume.
	@SuppressWarnings("resource") // shared singleton; stopped by Ryuk at JVM exit
	private static final GenericContainer<?> CONTAINER = new GenericContainer<>(
			DockerImageName.parse(TestImages.SEAWEEDFS))
			.withCommand("server", "-s3", "-s3.config=" + IDENTITIES_PATH, "-master.volumeSizeLimitMB=64",
					"-volume.max=50")
			.withCopyToContainer(Transferable.of(IDENTITIES), IDENTITIES_PATH).withExposedPorts(S3_PORT)
			// The gateway refuses an anonymous request once it is serving.
			.waitingFor(Wait.forHttp("/").forPort(S3_PORT).forStatusCode(403));

	static {
		CONTAINER.start();
	}

	private SeaweedFsS3() {
	}

	public static String endpoint() {
		return "http://" + CONTAINER.getHost() + ":" + CONTAINER.getMappedPort(S3_PORT);
	}

	/**
	 * Points {@code sessionlayer.recording.worm.*} at this store, in the given
	 * bucket. The Control Plane creates the bucket, with object lock, itself.
	 */
	public static void register(DynamicPropertyRegistry registry, String bucket) {
		registry.add("sessionlayer.recording.worm.endpoint", SeaweedFsS3::endpoint);
		registry.add("sessionlayer.recording.worm.bucket", () -> bucket);
		registry.add("sessionlayer.recording.worm.region", () -> REGION);
		registry.add("sessionlayer.recording.worm.access-key", () -> ACCESS_KEY);
		registry.add("sessionlayer.recording.worm.secret-key", () -> SECRET_KEY);
		registry.add("sessionlayer.recording.worm.path-style-access", () -> "true");
	}
}
