package io.sessionlayer.controlplane.recording;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.RecordingRef;
import io.sessionlayer.controlplane.data.runtime.SessionLease;
import io.sessionlayer.controlplane.data.runtime.SessionLeaseRepository;
import io.sessionlayer.controlplane.data.runtime.SshSession;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.r2dbc.core.DatabaseClient;

/**
 * Recordings no Gateway will finalize are failed with an audit row; a recording
 * whose session may still be running, or ended too recently for the Gateway to
 * have finished its upload, is left alone.
 */
class StuckRecordingReaperIT extends AbstractRecordingIT {

	// Well past the default one-hour stale-after.
	private static final Instant LONG_AGO = Instant.now().minus(Duration.ofHours(6));

	@Autowired
	private StuckRecordingReaper reaper;
	@Autowired
	private SessionLeaseRepository leases;
	@Autowired
	private DatabaseClient db;

	@Test
	void aRecordingWhoseSessionEndedLongAgoWithoutAFinalizeIsFailedAndAudited() {
		UUID nodeId = seedNode(Map.of("env", "prod"));
		SshSession session = session(nodeId, null);
		endSession(session.id(), LONG_AGO);
		RecordingRef stuck = recordingCreatedAt(session.id(), LONG_AGO);

		reaper.reap(Instant.now()).block();

		assertThat(status(stuck)).isEqualTo("failed");
		List<AuditEvent> reaps = reapEvents(stuck);
		assertThat(reaps).singleElement().satisfies(event -> {
			assertThat(event.actor()).isEqualTo(StuckRecordingReaper.ACTOR);
			assertThat(event.outcome()).isEqualTo("failure");
			assertThat(event.sessionId()).isEqualTo(session.id());
			assertThat(event.nodeId()).isEqualTo(nodeId);
			assertThat(event.nodeLabels().get("env").asString()).isEqualTo("prod");
			assertThat(event.detail().get("reason").asString()).isEqualTo("session_ended_without_finalize");
		});
	}

	@Test
	void aRecordingWhoseGatewayStoppedExtendingTheLeaseIsFailed() {
		SshSession session = session(null, Instant.now().plus(Duration.ofHours(8)));
		lease(session, LONG_AGO);
		RecordingRef stuck = recordingCreatedAt(session.id(), LONG_AGO);

		reaper.reap(Instant.now()).block();

		assertThat(status(stuck)).isEqualTo("failed");
		assertThat(reapEvents(stuck)).singleElement()
				.satisfies(event -> assertThat(event.detail().get("reason").asString()).isEqualTo("session_lost"));
	}

	@Test
	void aRecordingOfASessionWhoseLeaseIsStillExtendedIsLeftAlone() {
		// A run-to-TTL session outlives its grant while its Gateway keeps the lease
		// extended; an old recording is not on its own a stuck one.
		SshSession session = session(null, LONG_AGO);
		lease(session, Instant.now().plus(Duration.ofMinutes(10)));
		RecordingRef running = recordingCreatedAt(session.id(), LONG_AGO);

		reaper.reap(Instant.now()).block();

		assertThat(status(running)).isEqualTo("recording");
		assertThat(reapEvents(running)).isEmpty();
	}

	@Test
	void aRecordingWhoseSessionEndedRecentlyIsLeftForItsGatewayToFinalize() {
		SshSession session = session(null, null);
		endSession(session.id(), Instant.now().minus(Duration.ofMinutes(5)));
		RecordingRef finalizing = recordingCreatedAt(session.id(), LONG_AGO);

		reaper.reap(Instant.now()).block();

		assertThat(status(finalizing)).isEqualTo("recording");
	}

	@Test
	void aLeaselessSessionCountsAsLiveUntilItsGrantExpires() {
		SshSession inGrant = session(null, Instant.now().plus(Duration.ofMinutes(30)));
		RecordingRef inGrantRecording = recordingCreatedAt(inGrant.id(), LONG_AGO);
		SshSession pastGrant = session(null, LONG_AGO);
		RecordingRef pastGrantRecording = recordingCreatedAt(pastGrant.id(), LONG_AGO);

		reaper.reap(Instant.now()).block();

		assertThat(status(inGrantRecording)).isEqualTo("recording");
		assertThat(status(pastGrantRecording)).isEqualTo("failed");
	}

	@Test
	void aRecentRecordingAndAFinalizedOneAreNeverTouched() {
		SshSession forRecent = session(null, null);
		endSession(forRecent.id(), LONG_AGO);
		RecordingRef recent = recordingCreatedAt(forRecent.id(), Instant.now().minus(Duration.ofMinutes(5)));
		SshSession forFinalized = session(null, null);
		endSession(forFinalized.id(), LONG_AGO);
		RecordingRef finalized = recordings
				.save(RecordingRef
						.begin(UUID.randomUUID(), forFinalized.id(), objectKey(forFinalized.id()), "kms://customer-1",
								"governance", Instant.now().plusSeconds(86_400))
						.finalized(null, null, null, null, "finalized"))
				.block();
		backdate(finalized.id(), LONG_AGO);

		reaper.reap(Instant.now()).block();

		assertThat(status(recent)).isEqualTo("recording");
		assertThat(status(finalized)).isEqualTo("finalized");
	}

	@Test
	void aBatchLargerThanOneFetchIsReapedWhole() {
		// More rows than a reactive fetch requests at once: the audit writes share the
		// reaping statement's connection, so they must not start while it streams.
		// A session holds at most one recording, so each gets its own.
		List<RecordingRef> stuck = new ArrayList<>();
		for (int i = 0; i < 40; i++) {
			SshSession session = session(null, null);
			endSession(session.id(), LONG_AGO);
			stuck.add(recordingCreatedAt(session.id(), LONG_AGO));
		}

		assertThat(reaper.reap(Instant.now()).block(Duration.ofSeconds(30))).isGreaterThanOrEqualTo(40L);

		assertThat(stuck).allSatisfy(recording -> {
			assertThat(status(recording)).isEqualTo("failed");
			assertThat(reapEvents(recording)).hasSize(1);
		});
	}

	@Test
	void aReapedRecordingIsReapedOnce() {
		SshSession session = session(null, null);
		endSession(session.id(), LONG_AGO);
		RecordingRef stuck = recordingCreatedAt(session.id(), LONG_AGO);

		reaper.reap(Instant.now()).block();
		reaper.reap(Instant.now()).block();

		assertThat(reapEvents(stuck)).hasSize(1);
	}

	private SshSession session(UUID nodeId, Instant grantExpiry) {
		UUID sessionId = seedSession("reaper-" + unique(), nodeId);
		if (grantExpiry != null) {
			db.sql("UPDATE runtime.ssh_session SET grant_expiry = :at WHERE id = :id").bind("at", grantExpiry)
					.bind("id", sessionId).fetch().rowsUpdated().block();
		}
		return sessions.findById(sessionId).block();
	}

	private void endSession(UUID sessionId, Instant endedAt) {
		db.sql("UPDATE runtime.ssh_session SET ended_at = :at, end_reason = 'closed' WHERE id = :id")
				.bind("at", endedAt).bind("id", sessionId).fetch().rowsUpdated().block();
	}

	private void lease(SshSession session, Instant expiresAt) {
		leases.save(SessionLease.acquire(session.identity(), session.id(), "gw-a", LONG_AGO, expiresAt)).block();
	}

	private RecordingRef recordingCreatedAt(UUID sessionId, Instant createdAt) {
		RecordingRef saved = recordings.save(RecordingRef.begin(UUID.randomUUID(), sessionId, objectKey(sessionId),
				"kms://customer-1", "governance", Instant.now().plusSeconds(86_400))).block();
		backdate(saved.id(), createdAt);
		return saved;
	}

	private void backdate(UUID recordingId, Instant createdAt) {
		db.sql("UPDATE runtime.recording_ref SET created_at = :at WHERE id = :id").bind("at", createdAt)
				.bind("id", recordingId).fetch().rowsUpdated().block();
	}

	private String status(RecordingRef recording) {
		return recordings.findById(recording.id()).block().status();
	}

	private List<AuditEvent> reapEvents(RecordingRef recording) {
		return auditEvents.findByActor(StuckRecordingReaper.ACTOR).collectList().block().stream().filter(
				event -> "recording.reap".equals(event.action()) && recording.id().toString().equals(event.subject()))
				.toList();
	}
}
