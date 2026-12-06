package io.sessionlayer.controlplane.recording;

import io.sessionlayer.controlplane.data.runtime.RecordingRef;
import io.sessionlayer.controlplane.data.runtime.SshSession;
import java.time.Instant;
import java.util.UUID;

public record RecordingSummary(UUID id, UUID sessionId, String identity, UUID nodeId, String format, String status,
		String wormMode, Long sizeBytes, String hashChainHead, String encryptionKeyRef, boolean legalHold,
		Instant retentionUntil, Instant prunedAt, Instant startedAt, Instant endedAt, Instant createdAt,
		String containerFormat, String kid, String contentDigest, String objectVersionId) {

	static RecordingSummary of(RecordingRef ref, SshSession session) {
		return new RecordingSummary(ref.id(), ref.sessionId(), session == null ? null : session.identity(),
				session == null ? null : session.nodeId(), ref.format(), ref.status(), ref.wormMode(), ref.sizeBytes(),
				ref.hashChainHead(), ref.encryptionKeyRef(), ref.legalHold(), ref.retentionUntil(), ref.prunedAt(),
				session == null ? null : session.startedAt(), session == null ? null : session.endedAt(),
				ref.createdAt(), ref.containerFormat(), ref.kid(), ref.contentDigest(), ref.objectVersionId());
	}
}
