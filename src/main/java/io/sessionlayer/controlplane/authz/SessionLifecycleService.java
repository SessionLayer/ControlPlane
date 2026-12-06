package io.sessionlayer.controlplane.authz;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.data.runtime.SessionLeaseRepository;
import io.sessionlayer.controlplane.data.runtime.SshSession;
import io.sessionlayer.controlplane.data.runtime.SshSessionRepository;
import io.sessionlayer.controlplane.gateway.GatewayRequestException;
import io.sessionlayer.controlplane.gateway.GatewayRequestException.Reason;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.util.retry.Retry;
import tools.jackson.databind.JsonNode;

@Service
public class SessionLifecycleService {

	private static final Logger LOG = LoggerFactory.getLogger(SessionLifecycleService.class);

	/**
	 * The actor of the session.end row written for a session no Gateway reported
	 * ending.
	 */
	public static final String REAPER_ACTOR = "system:session-reaper";

	static final String ABANDONED = "abandoned";

	private static final int MAX_ABANDONED_BATCH = 500;

	// A session is abandoned when nothing can still report its end: it never ended,
	// and either every lease it held expired before the cutoff (the Gateway extends
	// a live session's lease ahead of expiry, so a lease left to lapse means its
	// Gateway is gone), or it never held one - break-glass, which the Gateway
	// always time-boxes - and its grant expired before the cutoff. The end time
	// recorded is that expiry: the last moment its Gateway still vouched for it.
	// One conditional UPDATE with SKIP LOCKED, so a late NotifySessionEnd and a
	// second replica's sweep both stay consistent.
	private static final String END_ABANDONED = """
			UPDATE runtime.ssh_session s
			   SET ended_at = GREATEST(s.started_at, COALESCE(
			         (SELECT max(l.expires_at) FROM runtime.session_lease l WHERE l.session_id = s.id),
			         s.grant_expiry, :now)),
			       end_reason = 'abandoned', version = s.version + 1, updated_at = now()
			 WHERE s.ended_at IS NULL
			   AND s.id IN (
			     SELECT s2.id FROM runtime.ssh_session s2
			      WHERE s2.ended_at IS NULL
			        AND ((EXISTS (SELECT 1 FROM runtime.session_lease l WHERE l.session_id = s2.id)
			              AND NOT EXISTS (SELECT 1 FROM runtime.session_lease l
			                               WHERE l.session_id = s2.id
			                                 AND (l.expires_at IS NULL OR l.expires_at >= :cutoff)))
			             OR (NOT EXISTS (SELECT 1 FROM runtime.session_lease l WHERE l.session_id = s2.id)
			                 AND s2.grant_expiry < :cutoff))
			      ORDER BY s2.started_at
			      LIMIT :limit
			      FOR UPDATE OF s2 SKIP LOCKED)
			RETURNING s.id, s.identity, s.node_id, s.gateway_id, s.access_model, s.ended_at,
			          COALESCE(s.jit_request_id, s.breakglass_activation_id, s.id) AS correlation_id""";

	private final SshSessionRepository sshSessions;
	private final SessionLeaseRepository sessionLeases;
	private final NodeRepository nodes;
	private final SessionLimitProperties properties;
	private final AuditEventStore audit;
	private final TransactionalOperator tx;
	private final DatabaseClient db;

	public SessionLifecycleService(SshSessionRepository sshSessions, SessionLeaseRepository sessionLeases,
			NodeRepository nodes, SessionLimitProperties properties, AuditEventStore audit, TransactionalOperator tx,
			DatabaseClient db) {
		this.sshSessions = sshSessions;
		this.sessionLeases = sessionLeases;
		this.nodes = nodes;
		this.properties = properties;
		this.audit = audit;
		this.tx = tx;
		this.db = db;
	}

	public Mono<Boolean> endSession(UUID callerGatewayId, UUID sessionId, String reason) {
		if (callerGatewayId == null || sessionId == null) {
			return Mono.error(refused());
		}
		Mono<Boolean> body = sshSessions.findById(sessionId).switchIfEmpty(Mono.error(refused())).flatMap(session -> {
			if (!callerGatewayId.equals(session.gatewayId())) {
				return Mono.error(refused());
			}
			Instant now = Instant.now();
			Mono<Void> stampEnd = session.endedAt() == null
					? sshSessions.save(session.ended(now, reason)).then()
					: Mono.empty();
			boolean stamped = session.endedAt() == null;
			return stampEnd.then(sessionLeases.releaseBySessionId(sessionId, now))
					.flatMap(released -> auditEnd(callerGatewayId, session, reason, stamped, released > 0)
							.thenReturn(released > 0));
		});
		// A lost @Version race with FinalizeRecording's end-stamp retries once: the
		// re-read sees the session already ended, skips the stamp, and releases the
		// lease idempotently.
		return tx.transactional(body)
				.retryWhen(Retry.max(1).filter(OptimisticLockingFailureException.class::isInstance));
	}

	public Mono<Instant> extendLease(UUID callerGatewayId, UUID sessionId) {
		if (callerGatewayId == null || sessionId == null) {
			return Mono.error(refused());
		}
		return sshSessions.findById(sessionId).switchIfEmpty(Mono.error(refused())).flatMap(session -> {
			if (!callerGatewayId.equals(session.gatewayId())) {
				return Mono.error(refused());
			}
			if (session.endedAt() != null) {
				return Mono.error(new GatewayRequestException(Reason.FAILED_PRECONDITION, "session already ended"));
			}
			Instant expiry = Instant.now().plus(properties.getLeaseExtension());
			return sessionLeases.extendBySessionId(sessionId, expiry).flatMap(rows -> {
				if (rows > 0) {
					return Mono.just(expiry);
				}
				LOG.warn("ExtendSessionLease refused for live session {}: lease already released/absent - if the "
						+ "reaper released it mid-run, concurrency under-counts until the session ends (check "
						+ "sessionlayer.session-limits.reaper.grace vs the Gateway extend cadence)", sessionId);
				return Mono.error(new GatewayRequestException(Reason.FAILED_PRECONDITION, "lease not extendable"));
			});
		});
	}

	/**
	 * Ends one batch of abandoned sessions as of {@code now}: sessions whose
	 * Gateway crashed before sending NotifySessionEnd, so nothing else ever would.
	 * Each gets an end time, end reason {@code abandoned}, its lease released (so
	 * it stops counting toward the concurrency limit, if its expiry had not already
	 * excluded it) and a {@code session.end} audit row, all in one transaction.
	 * {@code cutoff} is the reaper's grace: a lease that expired later than that
	 * may still be extended by a Gateway that was only briefly cut off.
	 */
	public Mono<Long> endAbandoned(Instant now, Instant cutoff) {
		Mono<Long> batch = db.sql(END_ABANDONED).bind("now", now).bind("cutoff", cutoff)
				.bind("limit", MAX_ABANDONED_BATCH)
				.map((row, meta) -> new Abandoned(row.get("id", UUID.class), row.get("identity", String.class),
						row.get("node_id", UUID.class), row.get("gateway_id", UUID.class),
						row.get("access_model", String.class), row.get("ended_at", Instant.class),
						row.get("correlation_id", UUID.class)))
				// Drained before the per-session writes: they run on this transaction's
				// connection, which cannot start a query while this one still streams.
				.all().collectList().flatMapMany(Flux::fromIterable)
				.concatMap(abandoned -> sessionLeases.releaseBySessionId(abandoned.sessionId(), now)
						.flatMap(released -> auditAbandoned(abandoned, released > 0)).thenReturn(abandoned))
				.count();
		return tx.transactional(batch);
	}

	private Mono<Void> auditAbandoned(Abandoned session, boolean released) {
		Map<String, String> detail = new HashMap<>();
		if (session.gatewayId() != null) {
			detail.put("gateway_id", session.gatewayId().toString());
		}
		detail.put("reason", ABANDONED);
		detail.put("ended_at", session.endedAt().toString());
		detail.put("lease_released", Boolean.toString(released));
		return nodeLabels(session.nodeId()).flatMap(
				labels -> audit.record(AuditRecord.builder(REAPER_ACTOR, session.identity(), "session.end", "success")
						.session(session.sessionId()).node(session.nodeId()).accessModel(session.accessModel())
						.nodeLabels(labels).correlationId(session.correlationId()).detail(detail).build()));
	}

	private record Abandoned(UUID sessionId, String identity, UUID nodeId, UUID gatewayId, String accessModel,
			Instant endedAt, UUID correlationId) {
	}

	private Mono<Void> auditEnd(UUID callerGatewayId, SshSession session, String reason, boolean stamped,
			boolean released) {
		if (!stamped && !released) {
			return Mono.empty();
		}
		Map<String, String> detail = new HashMap<>();
		detail.put("gateway_id", callerGatewayId.toString());
		detail.put("reason", reason);
		detail.put("lease_released", Boolean.toString(released));
		return nodeLabels(session.nodeId()).flatMap(labels -> audit
				.record(AuditRecord.builder(callerGatewayId.toString(), session.identity(), "session.end", "success")
						.session(session.id()).node(session.nodeId()).accessModel(session.accessModel())
						.nodeLabels(labels).correlationId(session.correlationId()).detail(detail).build()));
	}

	private Mono<Map<String, String>> nodeLabels(UUID nodeId) {
		if (nodeId == null) {
			return Mono.just(Map.of());
		}
		return nodes.findById(nodeId).map(node -> labelsOf(node.resolvedLabels())).defaultIfEmpty(Map.of());
	}

	private static Map<String, String> labelsOf(JsonNode resolvedLabels) {
		Map<String, String> labels = new HashMap<>();
		if (resolvedLabels != null && resolvedLabels.isObject()) {
			for (var entry : resolvedLabels.properties()) {
				labels.put(entry.getKey(), entry.getValue().asString());
			}
		}
		return labels;
	}

	private static GatewayRequestException refused() {
		return new GatewayRequestException(Reason.PERMISSION_DENIED, "session lifecycle request refused");
	}
}
