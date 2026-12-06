package io.sessionlayer.controlplane.recording;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * Marks {@code failed} the recordings that no Gateway can finalize any more. A
 * recording leaves {@code recording} only through FinalizeRecording, which the
 * Gateway sends once the session ends and its upload is done. If the Gateway
 * crashed, or sealing failed after BeginRecording, that never comes and the row
 * would claim a capture in progress forever.
 *
 * <p>
 * A recording is reaped once it is older than {@code stale-after} and its
 * session shows no sign of life for that long: the session ended more than
 * {@code stale-after} ago, or it never ended and holds no lease that was live
 * within {@code stale-after} (the Gateway extends a live session's lease ahead
 * of expiry, so a lease it stopped extending marks a lost Gateway). A session
 * that never held a lease - break-glass, which is always time-boxed - counts as
 * live until {@code stale-after} past its grant expiry. Each reaped recording
 * gets a {@code recording.reap} audit row in the same transaction. The claim is
 * one conditional UPDATE, so a Gateway that finalizes at the same moment either
 * wins (the row is no longer {@code recording}) or is refused as already
 * finalized; and concurrent replicas skip each other's rows.
 */
@Component
@ConditionalOnProperty(value = "sessionlayer.recording.reaper.enabled", havingValue = "true", matchIfMissing = true)
public class StuckRecordingReaper {

	static final Duration MIN_STALE_AFTER = Duration.ofMinutes(10);

	static final String ACTOR = "system:recording-reaper";

	private static final Logger LOG = LoggerFactory.getLogger(StuckRecordingReaper.class);

	private static final int MAX_BATCH = 500;

	private static final String REAP = """
			UPDATE runtime.recording_ref r
			   SET status = 'failed', version = r.version + 1, updated_at = now()
			  FROM runtime.ssh_session s
			 WHERE s.id = r.session_id AND r.status = 'recording'
			   AND r.id IN (
			     SELECT r2.id FROM runtime.recording_ref r2
			       JOIN runtime.ssh_session s2 ON s2.id = r2.session_id
			      WHERE r2.status = 'recording' AND r2.created_at < :cutoff
			        AND (s2.ended_at < :cutoff
			             OR (s2.ended_at IS NULL
			                 AND NOT EXISTS (SELECT 1 FROM runtime.session_lease l
			                                  WHERE l.session_id = s2.id AND l.released_at IS NULL
			                                    AND (l.expires_at IS NULL OR l.expires_at >= :cutoff))
			                 AND (EXISTS (SELECT 1 FROM runtime.session_lease l WHERE l.session_id = s2.id)
			                      OR s2.grant_expiry < :cutoff)))
			      ORDER BY r2.created_at
			      LIMIT :limit
			      FOR UPDATE OF r2 SKIP LOCKED)
			RETURNING r.id, r.session_id, s.node_id, s.access_model,
			          COALESCE(s.jit_request_id, s.breakglass_activation_id, s.id) AS correlation_id,
			          s.ended_at IS NOT NULL AS session_ended""";

	private final DatabaseClient db;
	private final NodeRepository nodes;
	private final AuditEventStore audit;
	private final TransactionalOperator tx;
	private final Duration staleAfter;

	public StuckRecordingReaper(DatabaseClient db, NodeRepository nodes, AuditEventStore audit,
			TransactionalOperator tx, @Value("${sessionlayer.recording.reaper.stale-after:PT1H}") Duration staleAfter) {
		this.db = db;
		this.nodes = nodes;
		this.audit = audit;
		this.tx = tx;
		this.staleAfter = effectiveStaleAfter(staleAfter);
	}

	@Scheduled(fixedDelayString = "${sessionlayer.recording.reaper.interval:PT15M}", initialDelayString = "${sessionlayer.recording.reaper.interval:PT15M}")
	public void sweep() {
		try {
			reap(Instant.now()).doOnNext(reaped -> {
				if (reaped > 0) {
					LOG.warn("stuck-recording reaper marked {} recording(s) failed: their Gateway never finalized "
							+ "them and their session shows no sign of life for {}", reaped, staleAfter);
				}
			}).onErrorResume(error -> {
				LOG.warn("stuck-recording reaper failed (retrying next cycle): {}", error.toString());
				return Mono.empty();
			}).block(Duration.ofSeconds(30));
		} catch (RuntimeException blockTimeout) {
			LOG.warn("stuck-recording reaper timed out (retrying next cycle): {}", blockTimeout.toString());
		}
	}

	/** Reaps one batch as of {@code now}; emits how many recordings it failed. */
	Mono<Long> reap(Instant now) {
		Instant cutoff = now.minus(staleAfter);
		Mono<Long> batch = db.sql(REAP).bind("cutoff", cutoff).bind("limit", MAX_BATCH)
				.map((row, meta) -> new Reaped(row.get("id", UUID.class), row.get("session_id", UUID.class),
						row.get("node_id", UUID.class), row.get("access_model", String.class),
						row.get("correlation_id", UUID.class),
						Boolean.TRUE.equals(row.get("session_ended", Boolean.class))))
				// Drained before the audit writes: they run on the same transaction's
				// connection, which cannot start a query while this one still streams.
				.all().collectList().flatMapMany(Flux::fromIterable).concatMap(reaped -> nodeLabels(reaped.nodeId())
						.flatMap(labels -> audit.record(auditRecord(reaped, labels))).thenReturn(reaped))
				.count();
		return tx.transactional(batch);
	}

	private AuditRecord auditRecord(Reaped reaped, Map<String, String> nodeLabels) {
		Map<String, String> detail = new HashMap<>();
		detail.put("recording_id", reaped.recordingId().toString());
		detail.put("status", "failed");
		detail.put("reason", reaped.sessionEnded() ? "session_ended_without_finalize" : "session_lost");
		detail.put("stale_after", staleAfter.toString());
		return AuditRecord.builder(ACTOR, reaped.recordingId().toString(), "recording.reap", "failure")
				.session(reaped.sessionId()).node(reaped.nodeId()).accessModel(reaped.accessModel())
				.nodeLabels(nodeLabels).correlationId(reaped.correlationId()).detail(detail).build();
	}

	private Mono<Map<String, String>> nodeLabels(UUID nodeId) {
		if (nodeId == null) {
			return Mono.just(Map.of());
		}
		return nodes.findById(nodeId).map(node -> {
			Map<String, String> labels = new HashMap<>();
			if (node.resolvedLabels() != null && node.resolvedLabels().isObject()) {
				node.resolvedLabels().properties()
						.forEach(entry -> labels.put(entry.getKey(), entry.getValue().asString()));
			}
			return labels;
		}).defaultIfEmpty(Map.of());
	}

	private record Reaped(UUID recordingId, UUID sessionId, UUID nodeId, String accessModel, UUID correlationId,
			boolean sessionEnded) {
	}

	private static Duration effectiveStaleAfter(Duration configured) {
		if (configured == null || configured.compareTo(MIN_STALE_AFTER) < 0) {
			LOG.warn(
					"sessionlayer.recording.reaper.stale-after={} is below the {} floor - clamping (a Gateway "
							+ "still retrying its upload and finalize must not lose the recording to the reaper)",
					configured, MIN_STALE_AFTER);
			return MIN_STALE_AFTER;
		}
		return configured;
	}
}
