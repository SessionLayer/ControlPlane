package io.sessionlayer.controlplane.recording;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.data.config.OperatorSettingsRepository;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.data.runtime.RecordingRef;
import io.sessionlayer.controlplane.data.runtime.RecordingRefRepository;
import io.sessionlayer.controlplane.data.runtime.SessionLeaseRepository;
import io.sessionlayer.controlplane.data.runtime.SshSession;
import io.sessionlayer.controlplane.data.runtime.SshSessionRepository;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * The legal hold lives in the object store, not only in the database: the store
 * is held first, and a recording held before it was finalized gets its
 * finalized version held too.
 */
class RecordingLegalHoldTest {

	private final RecordingRefRepository recordings = mock(RecordingRefRepository.class);
	private final SshSessionRepository sessions = mock(SshSessionRepository.class);
	private final AuditEventStore audit = mock(AuditEventStore.class);
	private final InMemoryRecordingStore store = new InMemoryRecordingStore();

	private final UUID recordingId = UUID.randomUUID();
	private final UUID sessionId = UUID.randomUUID();
	private final String objectKey = "recordings/" + sessionId + "/" + recordingId + ".cast.enc";

	@BeforeEach
	void setUp() {
		when(sessions.findById(any(UUID.class))).thenReturn(Mono.empty());
		when(recordings.save(any(RecordingRef.class))).thenAnswer(invocation -> Mono.just(invocation.getArgument(0)));
		when(audit.record(any(), any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
		when(audit.record(any(AuditRecord.class))).thenReturn(Mono.empty());
		store.seed(objectKey);
	}

	@Test
	void placingAndReleasingAHoldChangesTheStoreAndTheFlag() {
		when(recordings.findById(recordingId)).thenReturn(Mono.just(finalizedRef(false)));

		StepVerifier.create(retention(store).setLegalHold("custodian", recordingId, true, "litigation"))
				.assertNext(summary -> assertThat(summary.legalHold()).isTrue()).verifyComplete();
		assertThat(store.isHeld(objectKey)).isTrue();

		when(recordings.findById(recordingId)).thenReturn(Mono.just(finalizedRef(true)));
		StepVerifier.create(retention(store).setLegalHold("custodian", recordingId, false, null))
				.assertNext(summary -> assertThat(summary.legalHold()).isFalse()).verifyComplete();
		assertThat(store.isHeld(objectKey)).isFalse();
		verify(audit, times(2)).record(eq("custodian"), eq(recordingId.toString()), eq("recording.legal_hold"),
				eq("success"), eq(sessionId), any(), any());
	}

	@Test
	void aStoreThatRefusesTheHoldLeavesTheFlagAndTheAuditUntouched() {
		RecordingStore refusing = mock(RecordingStore.class);
		when(refusing.setLegalHold(any(), any(), eq(true)))
				.thenReturn(Mono.error(new IllegalStateException("object store down")));
		when(recordings.findById(recordingId)).thenReturn(Mono.just(finalizedRef(false)));

		StepVerifier.create(retention(refusing).setLegalHold("custodian", recordingId, true, "litigation"))
				.expectError(IllegalStateException.class).verify();

		verify(refusing).setLegalHold(objectKey, "v-pinned", true);
		verify(recordings, never()).save(any(RecordingRef.class));
		verify(audit, never()).record(any(), any(), any(), any(), any(), any(), any());
	}

	@Test
	void aHoldTheFlagAlreadyRecordsIsReappliedToTheStoreWithoutANewAuditRow() {
		when(recordings.findById(recordingId)).thenReturn(Mono.just(finalizedRef(true)));

		StepVerifier.create(retention(store).setLegalHold("custodian", recordingId, true, "litigation"))
				.assertNext(summary -> assertThat(summary.legalHold()).isTrue()).verifyComplete();

		assertThat(store.isHeld(objectKey)).isTrue();
		verify(recordings, never()).save(any(RecordingRef.class));
		verify(audit, never()).record(any(), any(), any(), any(), any(), any(), any());
	}

	@Test
	void aPrunedRecordingHasNoObjectToHold() {
		RecordingStore untouched = mock(RecordingStore.class);
		when(recordings.findById(recordingId))
				.thenReturn(Mono.just(finalizedRef(false).pruned("retention", null, Instant.now())));

		StepVerifier.create(retention(untouched).setLegalHold("custodian", recordingId, true, "litigation"))
				.assertNext(summary -> assertThat(summary.legalHold()).isTrue()).verifyComplete();

		verify(untouched, never()).setLegalHold(any(), any(), eq(true));
	}

	@Test
	void finalizingARecordingHeldWhileItRanHoldsTheVersionItPins() {
		RecordingStore worm = mock(RecordingStore.class);
		when(worm.setLegalHold(any(), any(), eq(true))).thenReturn(Mono.empty());
		UUID gatewayId = UUID.randomUUID();
		SshSession live = liveSession(gatewayId);
		RecordingRef heldWhileRecording = RecordingRef.begin(recordingId, live.id(), objectKey, "key-ref", "governance",
				Instant.now().plusSeconds(86_400), null).withLegalHold(true, "litigation");
		when(recordings.findById(recordingId)).thenReturn(Mono.just(heldWhileRecording));
		when(sessions.findById(live.id())).thenReturn(Mono.just(live));
		when(sessions.save(any(SshSession.class))).thenAnswer(invocation -> Mono.just(invocation.getArgument(0)));

		StepVerifier.create(registration(worm).finalizeRecording(gatewayId, recordingId, "finalized", null, null,
				"v-finalized", 42, null, null, 0, 0)).expectNext("finalized").verifyComplete();

		verify(worm).setLegalHold(objectKey, "v-finalized", true);
	}

	@Test
	void finalizingAnUnheldRecordingLeavesTheStoreAlone() {
		RecordingStore worm = mock(RecordingStore.class);
		UUID gatewayId = UUID.randomUUID();
		SshSession live = liveSession(gatewayId);
		RecordingRef recording = RecordingRef.begin(recordingId, live.id(), objectKey, "key-ref", "governance",
				Instant.now().plusSeconds(86_400), null);
		when(recordings.findById(recordingId)).thenReturn(Mono.just(recording));
		when(sessions.findById(live.id())).thenReturn(Mono.just(live));
		when(sessions.save(any(SshSession.class))).thenAnswer(invocation -> Mono.just(invocation.getArgument(0)));

		StepVerifier.create(registration(worm).finalizeRecording(gatewayId, recordingId, "finalized", null, null,
				"v-finalized", 42, null, null, 0, 0)).expectNext("finalized").verifyComplete();

		verify(worm, never()).setLegalHold(any(), any(), eq(true));
	}

	@Test
	void aStoreFailureAfterFinalizeDoesNotFailTheCommittedFinalize() {
		RecordingStore worm = mock(RecordingStore.class);
		when(worm.setLegalHold(any(), any(), eq(true)))
				.thenReturn(Mono.error(new IllegalStateException("object store down")));
		UUID gatewayId = UUID.randomUUID();
		SshSession live = liveSession(gatewayId);
		RecordingRef heldWhileRecording = RecordingRef.begin(recordingId, live.id(), objectKey, "key-ref", "governance",
				Instant.now().plusSeconds(86_400), null).withLegalHold(true, "litigation");
		when(recordings.findById(recordingId)).thenReturn(Mono.just(heldWhileRecording));
		when(sessions.findById(live.id())).thenReturn(Mono.just(live));
		when(sessions.save(any(SshSession.class))).thenAnswer(invocation -> Mono.just(invocation.getArgument(0)));

		StepVerifier.create(registration(worm).finalizeRecording(gatewayId, recordingId, "finalized", null, null,
				"v-finalized", 42, null, null, 0, 0)).expectNext("finalized").verifyComplete();
	}

	private RecordingRef finalizedRef(boolean held) {
		RecordingRef ref = RecordingRef.begin(recordingId, sessionId, objectKey, "kms://customer-1", "governance",
				Instant.now().plusSeconds(86_400), null).finalized(null, null, "v-pinned", null, "finalized");
		return held ? ref.withLegalHold(true, "litigation") : ref;
	}

	private RecordingRetentionService retention(RecordingStore recordingStore) {
		return new RecordingRetentionService(recordings, sessions, recordingStore, audit, mock(DatabaseClient.class));
	}

	@SuppressWarnings("unchecked")
	private RecordingRegistrationService registration(RecordingStore worm) {
		SessionLeaseRepository leases = mock(SessionLeaseRepository.class);
		when(leases.releaseBySessionId(any(UUID.class), any(Instant.class))).thenReturn(Mono.just(0));
		TransactionalOperator tx = mock(TransactionalOperator.class);
		when(tx.transactional(any(Mono.class))).thenAnswer(invocation -> invocation.getArgument(0));
		return new RecordingRegistrationService(mock(RecordingTokenService.class),
				mock(OperatorSettingsRepository.class), sessions, leases, recordings, mock(NodeRepository.class), worm,
				audit, tx);
	}

	private static SshSession liveSession(UUID gatewayId) {
		return SshSession.create("alice", null, "node-a", "deploy", gatewayId, "gw-a", "standing", List.of("shell"),
				null, "rule", null, null, 0L, Instant.now().plusSeconds(3600), Instant.now());
	}
}
