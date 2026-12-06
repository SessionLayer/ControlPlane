package io.sessionlayer.controlplane.data.runtime;

import io.sessionlayer.controlplane.data.Uuids;
import java.time.Instant;
import java.util.UUID;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.annotation.Version;
import org.springframework.data.relational.core.mapping.Table;

@Table(schema = "runtime", name = "recording_ref")
public record RecordingRef(@Id UUID id, UUID sessionId, String objectKey, String encryptionKeyRef, String hashChainHead,
		String wormMode, Long sizeBytes, Instant retentionUntil, boolean legalHold, String status, String format,
		String contentDigest, String objectVersionId, Instant prunedAt, String deleteMode, String deletedBy,
		String legalHoldReason, String kid, String containerFormat, @Version Long version,
		@CreatedDate Instant createdAt, @LastModifiedDate Instant updatedAt) {

	/** The one container a 1.0 Gateway writes (contracts/recording/slrec-v2.md). */
	public static final String CONTAINER_SLREC2 = "slrec2";

	public static RecordingRef create(UUID sessionId, String objectKey, String encryptionKeyRef, String hashChainHead,
			String wormMode, Long sizeBytes) {
		return new RecordingRef(Uuids.v7(), sessionId, objectKey, encryptionKeyRef, hashChainHead, wormMode, sizeBytes,
				null, false, "recording", "asciicast-v2", null, null, null, null, null, null, null, CONTAINER_SLREC2,
				null, null, null);
	}

	/**
	 * @param kid
	 *            the SLREC2 key id of the customer key handed to the Gateway for
	 *            this recording; with the container format it is write-once
	 */
	public static RecordingRef begin(UUID id, UUID sessionId, String objectKey, String encryptionKeyRef,
			String wormMode, Instant retentionUntil, String kid) {
		return new RecordingRef(id, sessionId, objectKey, encryptionKeyRef, null, wormMode, null, retentionUntil, false,
				"recording", "asciicast-v2", null, null, null, null, null, null, kid, CONTAINER_SLREC2, null, null,
				null);
	}

	public RecordingRef finalized(String hashChainHead, String contentDigest, String objectVersionId, Long sizeBytes,
			String status) {
		return new RecordingRef(id, sessionId, objectKey, encryptionKeyRef,
				hashChainHead != null ? hashChainHead : this.hashChainHead, wormMode,
				sizeBytes != null ? sizeBytes : this.sizeBytes, retentionUntil, legalHold, status, format,
				contentDigest != null ? contentDigest : this.contentDigest,
				objectVersionId != null ? objectVersionId : this.objectVersionId, prunedAt, deleteMode, deletedBy,
				legalHoldReason, kid, containerFormat, version, createdAt, updatedAt);
	}

	public RecordingRef withLegalHold(boolean held, String reason) {
		return new RecordingRef(id, sessionId, objectKey, encryptionKeyRef, hashChainHead, wormMode, sizeBytes,
				retentionUntil, held, status, format, contentDigest, objectVersionId, prunedAt, deleteMode, deletedBy,
				held ? reason : null, kid, containerFormat, version, createdAt, updatedAt);
	}

	public RecordingRef pruned(String deleteMode, String deletedBy, Instant prunedAt) {
		return new RecordingRef(id, sessionId, objectKey, encryptionKeyRef, hashChainHead, wormMode, sizeBytes,
				retentionUntil, legalHold, status, format, contentDigest, objectVersionId, prunedAt, deleteMode,
				deletedBy, legalHoldReason, kid, containerFormat, version, createdAt, updatedAt);
	}
}
