package io.sessionlayer.controlplane.recording;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import reactor.core.publisher.Mono;

public interface RecordingStore {

	Mono<Void> ensureReady();

	Mono<PresignedAccess> presignUpload(String objectKey, String wormMode, Instant retainUntil);

	Mono<PresignedAccess> presignDownload(String objectKey, String objectVersionId, Duration ttl);

	Mono<Void> deleteObject(String objectKey, String wormMode);

	/**
	 * Places or releases the store's own legal hold on a recording object, so a
	 * held version refuses deletion at the storage layer, whatever credential asks
	 * and whatever the retention mode. With a pinned {@code objectVersionId} only
	 * that version is changed; without one (a recording not yet finalized) every
	 * stored version of the key is. Idempotent by desired state.
	 */
	Mono<Void> setLegalHold(String objectKey, String objectVersionId, boolean held);

	Mono<Void> probe();

	record PresignedAccess(String url, String method, Map<String, String> requiredHeaders, long expiresAtEpochSeconds) {
	}
}
