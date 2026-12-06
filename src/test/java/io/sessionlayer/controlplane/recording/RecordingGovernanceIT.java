package io.sessionlayer.controlplane.recording;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sessionlayer.controlplane.authz.Identities;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.RecordingRef;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.ObjectLockLegalHoldStatus;
import software.amazon.awssdk.services.s3.model.S3Exception;

class RecordingGovernanceIT extends AbstractRecordingIT {

	@Test
	void governanceDeleteErasesObjectRetainsRowAndAudits() throws Exception {
		UUID nodeId = seedNode(Map.of("env", "prod"));
		UUID sessionId = seedSession("heidi-" + unique(), nodeId);
		String key = objectKey(sessionId);
		putObject(key, "governance", "sealed".getBytes());
		RecordingRef ref = seedRecording(sessionId, key, "governance", Instant.now().plusSeconds(86_400), false);

		String svc = "svc-rec-del-" + unique();
		String token = tokenWith(svc, PlatformPermissions.RECORDING_DELETE);
		client.method(org.springframework.http.HttpMethod.DELETE).uri("/v1/recordings/" + ref.id())
				.header("Authorization", "Bearer " + token).exchange().expectStatus().isNoContent();

		try (S3Client admin = adminS3()) {
			assertFullyErased(admin, key);
		}
		RecordingRef after = recordings.findById(ref.id()).block();
		assertThat(after).isNotNull();
		assertThat(after.prunedAt()).isNotNull();
		assertThat(after.deleteMode()).isEqualTo("governance");
		assertThat(after.deletedBy()).isEqualTo(Identities.serviceAccount(svc));
		assertThat(auditEvents.findByActor(Identities.serviceAccount(svc)).collectList().block())
				.anySatisfy(e -> assertThat(e.action()).isEqualTo("recording.delete"));
	}

	@Test
	void governanceDeleteRequiresRecordingDeletePermission() {
		UUID nodeId = seedNode(Map.of("env", "prod"));
		UUID sessionId = seedSession("ivan-" + unique(), nodeId);
		RecordingRef ref = seedRecording(sessionId, objectKey(sessionId), "governance",
				Instant.now().plusSeconds(86_400), false);

		String replayOnly = tokenWith("svc-rec-ro-" + unique(), PlatformPermissions.RECORDING_REPLAY);
		client.method(org.springframework.http.HttpMethod.DELETE).uri("/v1/recordings/" + ref.id())
				.header("Authorization", "Bearer " + replayOnly).exchange().expectStatus().isForbidden();
	}

	@Test
	void governanceDeleteIsIdempotent() throws Exception {
		UUID nodeId = seedNode(Map.of("env", "prod"));
		UUID sessionId = seedSession("judy-" + unique(), nodeId);
		String key = objectKey(sessionId);
		putObject(key, "governance", "sealed".getBytes());
		RecordingRef ref = seedRecording(sessionId, key, "governance", Instant.now().plusSeconds(86_400), false);

		String token = tokenWith("svc-rec-idem-" + unique(), PlatformPermissions.RECORDING_DELETE);
		for (int i = 0; i < 2; i++) {
			client.method(org.springframework.http.HttpMethod.DELETE).uri("/v1/recordings/" + ref.id())
					.header("Authorization", "Bearer " + token).exchange().expectStatus().isNoContent();
		}
	}

	@Test
	void complianceRecordingCannotBeDeleted() throws Exception {
		UUID nodeId = seedNode(Map.of("env", "prod"));
		UUID sessionId = seedSession("mallory-" + unique(), nodeId);
		String key = objectKey(sessionId);
		putObject(key, "compliance", "immutable".getBytes());
		RecordingRef ref = seedRecording(sessionId, key, "compliance", Instant.now().plusSeconds(86_400), false);

		String token = tokenWith("svc-rec-comp-" + unique(), PlatformPermissions.RECORDING_DELETE);
		client.method(org.springframework.http.HttpMethod.DELETE).uri("/v1/recordings/" + ref.id())
				.header("Authorization", "Bearer " + token).exchange().expectStatus().isEqualTo(409);

		try (S3Client admin = adminS3()) {
			assertThat(admin.headObject(b -> b.bucket(wormProperties.getBucket()).key(key)).contentLength())
					.isGreaterThan(0);
			String versionId = admin.headObject(b -> b.bucket(wormProperties.getBucket()).key(key)).versionId();
			assertThatThrownBy(
					() -> admin.deleteObject(b -> b.bucket(wormProperties.getBucket()).key(key).versionId(versionId)))
					.isInstanceOf(S3Exception.class);
		}
		assertThat(recordings.findById(ref.id()).block().prunedAt()).isNull();
	}

	@Test
	void legalHeldRecordingBlocksDeleteAndPrune() throws Exception {
		UUID nodeId = seedNode(Map.of("env", "prod"));
		UUID sessionId = seedSession("niaj-" + unique(), nodeId);
		String key = objectKey(sessionId);
		putObject(key, "governance", "sealed".getBytes());
		RecordingRef ref = seedRecording(sessionId, key, "governance", Instant.now().minusSeconds(3600), true);

		String token = tokenWith("svc-rec-hold-" + unique(), PlatformPermissions.RECORDING_DELETE);
		client.method(org.springframework.http.HttpMethod.DELETE).uri("/v1/recordings/" + ref.id())
				.header("Authorization", "Bearer " + token).exchange().expectStatus().isEqualTo(409);

		retention.prune("test").block();

		try (S3Client admin = adminS3()) {
			assertThat(admin.headObject(b -> b.bucket(wormProperties.getBucket()).key(key)).contentLength())
					.isGreaterThan(0);
		}
		assertThat(recordings.findById(ref.id()).block().prunedAt()).isNull();
	}

	@Test
	void legalHoldSetAndReleaseIsAuditedAndIdempotent() {
		UUID nodeId = seedNode(Map.of("env", "prod"));
		UUID sessionId = seedSession("olivia-" + unique(), nodeId);
		RecordingRef ref = seedRecording(sessionId, objectKey(sessionId), "governance",
				Instant.now().plusSeconds(86_400), false);

		String svc = "svc-rec-lh-" + unique();
		String token = tokenWith(svc, PlatformPermissions.RECORDING_DELETE);

		client.put().uri("/v1/recordings/" + ref.id() + "/legal-hold").header("Authorization", "Bearer " + token)
				.bodyValue(Map.of("held", true, "reason", "litigation")).exchange().expectStatus().isOk().expectBody()
				.jsonPath("$.legalHold").isEqualTo(true);
		client.put().uri("/v1/recordings/" + ref.id() + "/legal-hold").header("Authorization", "Bearer " + token)
				.bodyValue(Map.of("held", true)).exchange().expectStatus().isOk();
		client.put().uri("/v1/recordings/" + ref.id() + "/legal-hold").header("Authorization", "Bearer " + token)
				.bodyValue(Map.of("held", false)).exchange().expectStatus().isOk().expectBody().jsonPath("$.legalHold")
				.isEqualTo(false);

		List<AuditEvent> holds = auditEvents.findByActor(Identities.serviceAccount(svc)).collectList().block().stream()
				.filter(e -> e.action().equals("recording.legal_hold")).toList();
		assertThat(holds).hasSize(2);
		assertThat(recordings.findById(ref.id()).block().legalHold()).isFalse();
	}

	@Test
	void retentionJobPrunesPastRetentionGovernanceRecording() throws Exception {
		UUID nodeId = seedNode(Map.of("env", "prod"));
		UUID sessionId = seedSession("peggy-" + unique(), nodeId);
		String key = objectKey(sessionId);
		putObject(key, "governance", "sealed".getBytes());
		RecordingRef ref = seedRecording(sessionId, key, "governance", Instant.now().minusSeconds(3600), false);

		retention.prune("test").block();

		try (S3Client admin = adminS3()) {
			assertFullyErased(admin, key);
		}
		RecordingRef after = recordings.findById(ref.id()).block();
		assertThat(after.prunedAt()).isNotNull();
		assertThat(after.deleteMode()).isEqualTo("retention");
		assertThat(after.deletedBy()).isNull();
		assertThat(auditEvents.findBySessionId(sessionId).collectList().block())
				.anySatisfy(e -> assertThat(e.action()).isEqualTo("recording.prune"));
	}

	@Test
	void aLegalHoldHoldsThePinnedVersionInTheStoreUntilReleased() throws Exception {
		UUID nodeId = seedNode(Map.of("env", "prod"));
		UUID sessionId = seedSession("quentin-" + unique(), nodeId);
		String key = objectKey(sessionId);
		putObject(key, "governance", "sealed".getBytes());
		String versionId = currentVersion(key);
		RecordingRef ref = recordings
				.save(RecordingRef
						.begin(UUID.randomUUID(), sessionId, key, "kms://customer-1", "governance",
								Instant.now().plusSeconds(86_400), null)
						.finalized(null, null, versionId, null, "finalized"))
				.block();
		String token = tokenWith("svc-rec-s3hold-" + unique(), PlatformPermissions.RECORDING_DELETE);

		client.put().uri("/v1/recordings/" + ref.id() + "/legal-hold").header("Authorization", "Bearer " + token)
				.bodyValue(Map.of("held", true, "reason", "litigation")).exchange().expectStatus().isOk();

		try (S3Client admin = adminS3()) {
			assertThat(legalHold(admin, key, versionId)).isEqualTo(ObjectLockLegalHoldStatus.ON);
			// The credential the Control Plane erases with: governance retention is no
			// obstacle to it, the store's legal hold is.
			assertThatThrownBy(() -> admin.deleteObject(b -> b.bucket(wormProperties.getBucket()).key(key)
					.versionId(versionId).bypassGovernanceRetention(true))).isInstanceOf(S3Exception.class);
			assertThat(admin.headObject(b -> b.bucket(wormProperties.getBucket()).key(key).versionId(versionId))
					.contentLength()).isGreaterThan(0);
		}

		client.put().uri("/v1/recordings/" + ref.id() + "/legal-hold").header("Authorization", "Bearer " + token)
				.bodyValue(Map.of("held", false)).exchange().expectStatus().isOk();

		try (S3Client admin = adminS3()) {
			assertThat(legalHold(admin, key, versionId)).isEqualTo(ObjectLockLegalHoldStatus.OFF);
		}
		client.method(org.springframework.http.HttpMethod.DELETE).uri("/v1/recordings/" + ref.id())
				.header("Authorization", "Bearer " + token).exchange().expectStatus().isNoContent();
		try (S3Client admin = adminS3()) {
			assertFullyErased(admin, key);
		}
	}

	@Test
	void aHoldPlacedBeforeFinalizeHoldsEveryStoredVersionOfTheKey() throws Exception {
		UUID nodeId = seedNode(Map.of("env", "prod"));
		UUID sessionId = seedSession("rupert-" + unique(), nodeId);
		String key = objectKey(sessionId);
		putObject(key, "governance", "sealed".getBytes());
		String versionId = currentVersion(key);
		RecordingRef stillRecording = seedRecording(sessionId, key, "governance", Instant.now().plusSeconds(86_400),
				false, "recording");

		retention.setLegalHold("custodian", stillRecording.id(), true, "litigation").block();

		try (S3Client admin = adminS3()) {
			assertThat(legalHold(admin, key, versionId)).isEqualTo(ObjectLockLegalHoldStatus.ON);
		}
		retention.setLegalHold("custodian", stillRecording.id(), false, null).block();
		try (S3Client admin = adminS3()) {
			assertThat(legalHold(admin, key, versionId)).isEqualTo(ObjectLockLegalHoldStatus.OFF);
		}
	}

	private String currentVersion(String key) {
		try (S3Client admin = adminS3()) {
			return admin.headObject(b -> b.bucket(wormProperties.getBucket()).key(key)).versionId();
		}
	}

	private ObjectLockLegalHoldStatus legalHold(S3Client admin, String key, String versionId) {
		return admin.getObjectLegalHold(b -> b.bucket(wormProperties.getBucket()).key(key).versionId(versionId))
				.legalHold().status();
	}
}
