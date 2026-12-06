package io.sessionlayer.controlplane.audit;

import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import java.time.temporal.ChronoUnit;
import java.util.List;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;

/**
 * Audit rows for tests that need a row the store would not write: a chosen
 * occurred_at (a search window, a partition), or a backdated row. Every row is
 * chained, as the schema requires, under the same lock as the store's appends.
 *
 * <p>
 * Such rows make the shared test database's chain non-monotone, which the
 * verifier reports. A test that verifies the chain in the shared database
 * therefore takes a {@link #checkpoint} first and verifies only what follows
 * it.
 */
public final class AuditChainTestSupport {

	private AuditChainTestSupport() {
	}

	/** The newest row's seq and record_hash: where a test's own window starts. */
	public record Checkpoint(long seq, String recordHash) {
	}

	/**
	 * Appends {@code unchained} after the head with its own occurred_at, linked and
	 * hashed: what a holder of the runtime database credential could write.
	 */
	public static Mono<AuditEvent> appendChained(DatabaseClient db, TransactionalOperator tx,
			AuditEventRepository events, AuditEvent event) {
		// What timestamptz keeps, so the stored row recomputes to the hash.
		AuditEvent unchained = event.withOccurredAt(event.occurredAt().truncatedTo(ChronoUnit.MICROS));
		Mono<AuditEvent> append = db.sql("SELECT pg_advisory_xact_lock(:k)")
				.bind("k", PostgresAuditEventStore.CHAIN_LOCK).fetch().rowsUpdated()
				.then(db.sql("SELECT record_hash FROM runtime.audit_event ORDER BY seq DESC LIMIT 1")
						.map((row, meta) -> row.get("record_hash", String.class)).first()
						.defaultIfEmpty(AuditRecordHash.GENESIS))
				.flatMap(prev -> events.save(unchained.withChain(prev, AuditRecordHash.recordHash(prev, unchained))));
		return tx.transactional(append);
	}

	/** The head now, or null when the chain is empty. */
	public static Checkpoint checkpoint(AuditEventRepository events) {
		AuditEvent head = events.findHead().block();
		return head == null ? null : new Checkpoint(head.seq(), head.recordHash());
	}

	/** The rows from the checkpoint on (all rows when it is null), in seq order. */
	public static List<AuditEvent> chainSince(AuditEventRepository events, Checkpoint checkpoint) {
		return (checkpoint == null
				? events.findChainOrdered()
				: events.findChainFrom(checkpoint.seq(), Integer.MAX_VALUE)).collectList().block();
	}

	/**
	 * Verifies everything from the checkpoint on, anchored on it (or from the
	 * oldest row when it is null).
	 */
	public static AuditChainVerifier.Result verifySince(AuditEventStore store, Checkpoint checkpoint) {
		AuditEventStore.ChainPage page = checkpoint == null
				? store.verifyChain(null, null, Integer.MAX_VALUE - 1).block()
				: store.verifyChain(checkpoint.seq(), checkpoint.recordHash(), Integer.MAX_VALUE - 1).block();
		return page.result();
	}
}
