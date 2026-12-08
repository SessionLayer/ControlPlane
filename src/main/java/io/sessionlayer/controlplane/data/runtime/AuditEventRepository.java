package io.sessionlayer.controlplane.data.runtime;

import java.util.UUID;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

public interface AuditEventRepository extends ReactiveCrudRepository<AuditEvent, UUID> {

	Flux<AuditEvent> findByCorrelationId(UUID correlationId);

	Flux<AuditEvent> findByActor(String actor);

	Flux<AuditEvent> findBySessionId(UUID sessionId);

	/**
	 * Every row in {@code seq} order (the DB-assigned total order: increasing, but
	 * not gapless - an aborted insert consumes a value, so the linkage, not seq
	 * density, proves contiguity). Every row is chained ({@code record_hash} and
	 * {@code prev_hash} are NOT NULL), and none is filtered out, so the verifier
	 * sees whatever search can show.
	 */
	@Query("SELECT * FROM runtime.audit_event ORDER BY seq")
	Flux<AuditEvent> findChainOrdered();

	/** At most {@code limit} rows from {@code fromSeq} on, in seq order. */
	@Query("SELECT * FROM runtime.audit_event WHERE seq >= :fromSeq ORDER BY seq LIMIT :limit")
	Flux<AuditEvent> findChainFrom(long fromSeq, int limit);

	/** The newest row, by seq: the chain head. */
	@Query("SELECT * FROM runtime.audit_event ORDER BY seq DESC LIMIT 1")
	Mono<AuditEvent> findHead();

	/** The newest row with this action, by seq. */
	@Query("SELECT * FROM runtime.audit_event WHERE action = :action ORDER BY seq DESC LIMIT 1")
	Mono<AuditEvent> findNewestByAction(String action);

	/**
	 * The newest {@code audit.prune} row, through the partial index
	 * {@code idx_audit_prune}. The action is a literal, not a parameter, so the
	 * index serves every execution of the prepared statement, a generic plan's
	 * included: a parameter would leave a generic plan to scan the chain.
	 */
	@Query("SELECT * FROM runtime.audit_event WHERE action = 'audit.prune' ORDER BY seq DESC LIMIT 1")
	Mono<AuditEvent> findNewestPrune();
}
