package io.sessionlayer.controlplane.recording;

import jakarta.annotation.PreDestroy;
import java.net.URI;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import javax.net.ssl.TrustManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.http.apache5.Apache5HttpClient;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.S3Configuration;
import software.amazon.awssdk.services.s3.model.BucketAlreadyExistsException;
import software.amazon.awssdk.services.s3.model.BucketAlreadyOwnedByYouException;
import software.amazon.awssdk.services.s3.model.CreateBucketRequest;
import software.amazon.awssdk.services.s3.model.DeleteMarkerEntry;
import software.amazon.awssdk.services.s3.model.DeleteObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectLockConfigurationRequest;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.HeadBucketRequest;
import software.amazon.awssdk.services.s3.model.ListObjectVersionsRequest;
import software.amazon.awssdk.services.s3.model.NoSuchBucketException;
import software.amazon.awssdk.services.s3.model.ObjectLockEnabled;
import software.amazon.awssdk.services.s3.model.ObjectLockLegalHold;
import software.amazon.awssdk.services.s3.model.ObjectLockLegalHoldStatus;
import software.amazon.awssdk.services.s3.model.ObjectLockMode;
import software.amazon.awssdk.services.s3.model.ObjectVersion;
import software.amazon.awssdk.services.s3.model.PutObjectLegalHoldRequest;
import software.amazon.awssdk.services.s3.model.PutObjectRequest;
import software.amazon.awssdk.services.s3.model.S3Exception;
import software.amazon.awssdk.services.s3.presigner.S3Presigner;
import software.amazon.awssdk.services.s3.presigner.model.GetObjectPresignRequest;
import software.amazon.awssdk.services.s3.presigner.model.PresignedGetObjectRequest;
import software.amazon.awssdk.services.s3.presigner.model.PresignedPutObjectRequest;
import software.amazon.awssdk.services.s3.presigner.model.PutObjectPresignRequest;

@Component
public class WormObjectStore implements RecordingStore {

	private static final Logger LOG = LoggerFactory.getLogger(WormObjectStore.class);

	private final WormProperties properties;
	private final S3Client s3;
	private final S3Presigner presigner;
	private final AtomicBoolean bucketEnsured = new AtomicBoolean(false);

	public WormObjectStore(WormProperties properties) {
		this.properties = properties;
		AwsCredentialsProvider credentials = credentialsProvider(properties);
		Region region = Region.of(properties.getRegion());
		S3Configuration serviceConfig = S3Configuration.builder().pathStyleAccessEnabled(properties.isPathStyleAccess())
				.build();
		URI endpoint = endpointUri(properties.getEndpoint());

		var clientBuilder = S3Client.builder().region(region).credentialsProvider(credentials)
				.serviceConfiguration(serviceConfig);
		var presignerBuilder = S3Presigner.builder().region(region).credentialsProvider(credentials)
				.serviceConfiguration(serviceConfig);
		if (endpoint != null) {
			clientBuilder.endpointOverride(endpoint);
			presignerBuilder.endpointOverride(endpoint);
		}
		// The presigner opens no connection, so only the client needs the trust.
		TrustManager[] trust = WormTlsTrust.forProperties(properties);
		if (trust != null) {
			clientBuilder.httpClientBuilder(Apache5HttpClient.builder().tlsTrustManagersProvider(() -> trust));
		}
		this.s3 = clientBuilder.build();
		this.presigner = presignerBuilder.build();
	}

	// Creates the bucket at startup so the request path never does bucket I/O
	// inside
	// a DB transaction. Best-effort: if the store is down at boot, the first upload
	// re-ensures (fail-closed, not fail-boot).
	@EventListener(ApplicationReadyEvent.class)
	void warmUp() {
		ensureReady().subscribe(ignored -> {
		}, error -> LOG.warn("WORM bucket warm-up failed (will retry on first upload): {}", error.toString()));
	}

	@Override
	public Mono<Void> ensureReady() {
		return Mono.<Void>fromRunnable(this::ensureBucketBlocking).subscribeOn(Schedulers.boundedElastic());
	}

	@Override
	public Mono<PresignedAccess> presignUpload(String objectKey, String wormMode, Instant retainUntil) {
		return Mono.fromCallable(() -> presignUploadBlocking(objectKey, wormMode, retainUntil))
				.subscribeOn(Schedulers.boundedElastic());
	}

	@Override
	public Mono<PresignedAccess> presignDownload(String objectKey, String objectVersionId, Duration ttl) {
		return Mono.fromCallable(() -> presignDownloadBlocking(objectKey, objectVersionId, ttl))
				.subscribeOn(Schedulers.boundedElastic());
	}

	@Override
	public Mono<Void> deleteObject(String objectKey, String wormMode) {
		if ("compliance".equals(wormMode)) {
			return Mono.error(new UnsupportedOperationException("compliance-mode recordings are un-deletable"));
		}
		// Object lock means a versioned bucket: a key-only delete writes a delete
		// marker
		// and the governance-locked version survives, so erasure would be illusory and
		// storage never reclaimed. Real erasure removes every version and delete marker
		// of the key, bypassing governance retention (the credential carries
		// s3:BypassGovernanceRetention).
		return Mono.<Void>fromRunnable(() -> deleteAllVersionsBlocking(objectKey))
				.subscribeOn(Schedulers.boundedElastic());
	}

	private void deleteAllVersionsBlocking(String objectKey) {
		String bucket = properties.getBucket();
		ListObjectVersionsRequest request = ListObjectVersionsRequest.builder().bucket(bucket).prefix(objectKey)
				.build();
		// prefix is a starts-with match, so filter to the EXACT key (a sibling key that
		// shares the prefix must not be erased).
		s3.listObjectVersionsPaginator(request).forEach(page -> {
			for (ObjectVersion version : page.versions()) {
				if (version.key().equals(objectKey)) {
					deleteVersion(bucket, objectKey, version.versionId());
				}
			}
			for (DeleteMarkerEntry marker : page.deleteMarkers()) {
				if (marker.key().equals(objectKey)) {
					deleteVersion(bucket, objectKey, marker.versionId());
				}
			}
		});
	}

	private void deleteVersion(String bucket, String key, String versionId) {
		s3.deleteObject(DeleteObjectRequest.builder().bucket(bucket).key(key).versionId(versionId)
				.bypassGovernanceRetention(true).build());
	}

	@Override
	public Mono<Void> setLegalHold(String objectKey, String objectVersionId, boolean held) {
		return Mono.<Void>fromRunnable(() -> setLegalHoldBlocking(objectKey, objectVersionId, held))
				.subscribeOn(Schedulers.boundedElastic());
	}

	// An S3 legal hold is per object version and independent of the retention mode:
	// a held version refuses deletion even with s3:BypassGovernanceRetention, which
	// this Control Plane's own erase path carries. The pinned (finalized) version
	// is
	// the one replay and export serve, so it is the one held. Before finalize there
	// is none, so every stored version of the exact key is held; finalize then
	// holds
	// the version it pins.
	private void setLegalHoldBlocking(String objectKey, String objectVersionId, boolean held) {
		String bucket = properties.getBucket();
		ObjectLockLegalHold status = ObjectLockLegalHold.builder()
				.status(held ? ObjectLockLegalHoldStatus.ON : ObjectLockLegalHoldStatus.OFF).build();
		if (objectVersionId != null && !objectVersionId.isBlank()) {
			putLegalHold(bucket, objectKey, objectVersionId, status);
			return;
		}
		ListObjectVersionsRequest request = ListObjectVersionsRequest.builder().bucket(bucket).prefix(objectKey)
				.build();
		// Delete markers carry no data and cannot be held; only real versions are.
		s3.listObjectVersionsPaginator(request).versions().stream().filter(version -> version.key().equals(objectKey))
				.forEach(version -> putLegalHold(bucket, objectKey, version.versionId(), status));
	}

	private void putLegalHold(String bucket, String key, String versionId, ObjectLockLegalHold status) {
		s3.putObjectLegalHold(PutObjectLegalHoldRequest.builder().bucket(bucket).key(key).versionId(versionId)
				.legalHold(status).build());
	}

	@Override
	public Mono<Void> probe() {
		return Mono
				.<Void>fromRunnable(
						() -> s3.headBucket(HeadBucketRequest.builder().bucket(properties.getBucket()).build()))
				.subscribeOn(Schedulers.boundedElastic());
	}

	private PresignedAccess presignUploadBlocking(String objectKey, String wormMode, Instant retainUntil) {
		PutObjectRequest put = PutObjectRequest.builder().bucket(properties.getBucket()).key(objectKey)
				.objectLockMode(objectLockMode(wormMode)).objectLockRetainUntilDate(retainUntil).build();
		PutObjectPresignRequest presignRequest = PutObjectPresignRequest.builder()
				.signatureDuration(properties.getCredentialTtl()).putObjectRequest(put).build();
		PresignedPutObjectRequest presigned = presigner.presignPutObject(presignRequest);
		// The signed headers (x-amz-object-lock-*, host) are part of the signature and
		// the Gateway must replay them verbatim: a changed value breaks it and the
		// store
		// refuses the PUT, so the lock cannot be stripped.
		return new PresignedAccess(presigned.url().toString(), presigned.httpRequest().method().name(),
				signedHeaders(presigned.signedHeaders()), presigned.expiration().getEpochSecond());
	}

	// Read-only presigned GET for admin replay/export; the object stays
	// customer-key encrypted end to end.
	private PresignedAccess presignDownloadBlocking(String objectKey, String objectVersionId, Duration ttl) {
		// Pin the finalized version: Object Lock protects a version, not the key from a
		// new PUT, so an unversioned GET could serve a later shadow version. Null (an
		// N-1 recording) falls back to current.
		GetObjectRequest.Builder getBuilder = GetObjectRequest.builder().bucket(properties.getBucket()).key(objectKey);
		if (objectVersionId != null && !objectVersionId.isBlank()) {
			getBuilder.versionId(objectVersionId);
		}
		GetObjectRequest get = getBuilder.build();
		GetObjectPresignRequest presignRequest = GetObjectPresignRequest.builder().signatureDuration(ttl)
				.getObjectRequest(get).build();
		PresignedGetObjectRequest presigned = presigner.presignGetObject(presignRequest);
		return new PresignedAccess(presigned.url().toString(), presigned.httpRequest().method().name(),
				signedHeaders(presigned.signedHeaders()), presigned.expiration().getEpochSecond());
	}

	private static Map<String, String> signedHeaders(Map<String, List<String>> signed) {
		return signed.entrySet().stream()
				.collect(Collectors.toMap(Map.Entry::getKey, entry -> String.join(",", entry.getValue())));
	}

	// Create-if-absent with object lock enabled (which also turns on versioning).
	// An existing bucket is verified by verifyObjectLockEnabled.
	private void ensureBucketBlocking() {
		if (bucketEnsured.get()) {
			return;
		}
		String bucket = properties.getBucket();
		try {
			s3.headBucket(HeadBucketRequest.builder().bucket(bucket).build());
			// A pre-existing bucket without object lock would silently drop WORM
			// immutability; surface that at startup, not once per recording.
			verifyObjectLockEnabled(bucket);
		} catch (NoSuchBucketException absent) {
			createBucket(bucket);
		} catch (S3Exception maybeMissing) {
			if (maybeMissing.statusCode() == 404) {
				createBucket(bucket);
			} else {
				throw maybeMissing;
			}
		}
		bucketEnsured.set(true);
	}

	private void verifyObjectLockEnabled(String bucket) {
		ObjectLockEnabled enabled;
		try {
			enabled = s3.getObjectLockConfiguration(GetObjectLockConfigurationRequest.builder().bucket(bucket).build())
					.objectLockConfiguration().objectLockEnabled();
		} catch (S3Exception e) {
			// A missing object-lock configuration is a definitive "not immutable": fail
			// fast. Any other failure (a read-permission gap, a store that can't answer)
			// warns and proceeds; the per-upload lock header is still the hard fail-closed
			// control.
			String code = e.awsErrorDetails() != null ? e.awsErrorDetails().errorCode() : "";
			if ("ObjectLockConfigurationNotFoundError".equals(code)) {
				throw notImmutable(bucket, e);
			}
			LOG.warn("could not verify object-lock on WORM bucket {} (errorCode={}); per-upload lock header remains "
					+ "the control", bucket, code, e);
			return;
		}
		if (enabled != ObjectLockEnabled.ENABLED) {
			throw notImmutable(bucket, null);
		}
		LOG.info("WORM recording bucket {} object-lock verified ENABLED", bucket);
	}

	private static IllegalStateException notImmutable(String bucket, Throwable cause) {
		return new IllegalStateException("WORM recording bucket " + bucket
				+ " is not object-lock enabled: recordings would not be immutable - enable object-lock "
				+ "on the bucket before starting.", cause);
	}

	private void createBucket(String bucket) {
		try {
			s3.createBucket(CreateBucketRequest.builder().bucket(bucket).objectLockEnabledForBucket(true).build());
			LOG.info("created WORM recording bucket {} (object-lock enabled)", bucket);
		} catch (BucketAlreadyOwnedByYouException | BucketAlreadyExistsException raced) {
			LOG.debug("WORM bucket {} already present (concurrent ensure)", bucket);
		}
	}

	private static ObjectLockMode objectLockMode(String wormMode) {
		return "compliance".equals(wormMode) ? ObjectLockMode.COMPLIANCE : ObjectLockMode.GOVERNANCE;
	}

	private static AwsCredentialsProvider credentialsProvider(WormProperties properties) {
		if (properties.getAccessKey() != null && !properties.getAccessKey().isBlank()) {
			return StaticCredentialsProvider
					.create(AwsBasicCredentials.create(properties.getAccessKey(), properties.getSecretKey()));
		}
		return DefaultCredentialsProvider.create();
	}

	private static URI endpointUri(String endpoint) {
		return (endpoint == null || endpoint.isBlank()) ? null : URI.create(endpoint);
	}

	@PreDestroy
	void close() {
		for (AutoCloseable closeable : List.of(s3, presigner)) {
			try {
				closeable.close();
			} catch (Exception ignored) {
				LOG.debug("error closing WORM S3 client (shutdown)");
			}
		}
	}
}
