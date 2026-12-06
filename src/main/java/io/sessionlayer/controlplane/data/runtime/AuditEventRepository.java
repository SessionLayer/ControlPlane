package io.sessionlayer.controlplane.data.runtime;

import java.util.UUID;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;

public interface AuditEventRepository extends ReactiveCrudRepository<AuditEvent, UUID> {

	Flux<AuditEvent> findByCorrelationId(UUID correlationId);

	Flux<AuditEvent> findByActor(String actor);

	Flux<AuditEvent> findBySessionId(UUID sessionId);

	/**
	 * The hash-chained rows in {@code seq} order (the DB-assigned total order:
	 * increasing, but not gapless - an aborted insert consumes a value, so the
	 * linkage, not seq density, proves contiguity). Filtered to rows that carry a
	 * {@code record_hash} (the chained rows) so a mix with any pre-chain history
	 * verifies cleanly. Backs the {@code AuditChainVerifier} tamper-evidence check.
	 */
	@Query("SELECT * FROM runtime.audit_event WHERE record_hash IS NOT NULL ORDER BY seq")
	Flux<AuditEvent> findChainOrdered();
}
