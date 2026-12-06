package io.sessionlayer.controlplane.audit;

import io.r2dbc.postgresql.codec.Json;
import io.r2dbc.spi.Parameters;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import io.sessionlayer.controlplane.web.CursorPages;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionSynchronization;
import org.springframework.transaction.reactive.TransactionSynchronizationManager;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

@Service
public class PostgresAuditEventStore implements AuditEventStore {

	private static final Logger LOG = LoggerFactory.getLogger(PostgresAuditEventStore.class);

	private static final long CHAIN_LOCK = 0x53_4C_5F_41_55_44_5F_43L;

	private static final Duration FORWARD_TIMEOUT = Duration.ofSeconds(5);

	private static final String LATEST_HASH = "SELECT record_hash FROM runtime.audit_event "
			+ "WHERE record_hash IS NOT NULL ORDER BY seq DESC LIMIT 1";

	// The identity sequence behind audit_event.seq (V1__baseline.sql, CACHE 1).
	private static final String ALLOCATE_SEQ = "SELECT nextval('runtime.audit_event_seq_seq') AS seq "
			+ "FROM generate_series(1, $1)";

	private static final String BATCH_INSERT_PREFIX = "INSERT INTO runtime.audit_event (id, seq, occurred_at, actor, "
			+ "subject, action, outcome, correlation_id, session_id, node_id, node_labels, source_ip, access_model, "
			+ "capabilities, detail, prev_hash, record_hash, version, created_at) OVERRIDING SYSTEM VALUE VALUES ";

	private static final int BATCH_COLUMNS = 19;

	// Rows per INSERT: 1000 x 19 parameters stays well under the protocol's 65535.
	static final int BATCH_ROWS = 1000;

	private final AuditEventRepository events;
	private final ObjectMapper objectMapper;
	private final DatabaseClient db;
	private final TransactionalOperator tx;
	private final AuditForwarder forwarder;
	private final IdentityMatching identities;

	public PostgresAuditEventStore(AuditEventRepository events, ObjectMapper objectMapper, DatabaseClient db,
			TransactionalOperator tx, AuditForwarder forwarder, IdentityMatching identities) {
		this.events = events;
		this.objectMapper = objectMapper;
		this.db = db;
		this.tx = tx;
		this.forwarder = forwarder;
		this.identities = identities;
	}

	@Override
	public Mono<Void> record(AuditRecord record) {
		return insert(record, detailNode(record.detail(), null, null));
	}

	@Override
	public Mono<Void> recordChange(String actor, String subject, String action, Map<String, String> detail,
			Object before, Object after) {
		return insert(AuditRecord.of(actor, subject, action, "success", null, null, detail),
				detailNode(detail, before, after));
	}

	private ObjectNode detailNode(Map<String, String> detail, Object before, Object after) {
		ObjectNode node = objectMapper.createObjectNode();
		if (detail != null) {
			detail.forEach(node::put);
		}
		if (before != null) {
			node.set("before", objectMapper.valueToTree(before));
		}
		if (after != null) {
			node.set("after", objectMapper.valueToTree(after));
		}
		return node;
	}

	// A node-label snapshot is stored as a jsonb OBJECT; an absent/empty map stays
	// null (matches the immortal null history + the "no labels known" deny path)
	// rather than an empty object, so a label-scoped auditor never matches it.
	private ObjectNode labelsNode(Map<String, String> labels) {
		if (labels == null || labels.isEmpty()) {
			return null;
		}
		ObjectNode node = objectMapper.createObjectNode();
		labels.forEach(node::put);
		return node;
	}

	private Mono<Void> insert(AuditRecord rec, ObjectNode detailNode) {
		// Truncate to microseconds so the value hashed equals the value that
		// round-trips from the timestamptz column (the chain must recompute exactly).
		Instant occurredAt = Instant.now().truncatedTo(ChronoUnit.MICROS);
		AuditEvent event = AuditEvent.create(occurredAt, rec.actor(), rec.subject(), rec.action(), rec.outcome(),
				rec.correlationId(), rec.sessionId(), rec.nodeId(), labelsNode(rec.nodeLabels()), rec.sourceIp(),
				rec.accessModel(), rec.capabilities(), detailNode);
		Mono<AuditEvent> chainedInsert = db.sql("SELECT pg_advisory_xact_lock(:k)").bind("k", CHAIN_LOCK).fetch()
				.rowsUpdated()
				.then(db.sql(LATEST_HASH).map((row, meta) -> row.get("record_hash", String.class)).first()
						.defaultIfEmpty(AuditRecordHash.GENESIS))
				.flatMap(
						prevHash -> events.save(event.withChain(prevHash, AuditRecordHash.recordHash(prevHash, event))))
				.flatMap(saved -> forwardAfterCommit(saved).thenReturn(saved));
		return tx.transactional(chainedInsert).then();
	}

	/**
	 * One chain-lock acquisition and one latest-hash read for the whole list, the
	 * links computed in memory, and set-based inserts. The rows are field for field
	 * what {@link #record(AuditRecord)} writes, so the verifier and search cannot
	 * tell the two apart.
	 *
	 * <p>
	 * Chain order is seq order by construction, not by the evaluation order of a
	 * VALUES list: the N sequence values are drawn first, sorted ascending, and
	 * written explicitly in list order. Every writer of this table takes the chain
	 * lock before it draws a value (record() inserts after the lock, this after the
	 * lock), and the sequence does not cache, so all N are above every chained row
	 * before them and below every one after.
	 */
	@Override
	public Mono<Void> recordAll(List<AuditRecord> records) {
		if (records.isEmpty()) {
			return Mono.empty();
		}
		List<AuditEvent> unchained = new ArrayList<>(records.size());
		for (AuditRecord rec : records) {
			Instant now = Instant.now().truncatedTo(ChronoUnit.MICROS);
			// version and created_at as save() stamps them: the initial version, and
			// the auditing clock.
			AuditEvent created = AuditEvent.create(now, rec.actor(), rec.subject(), rec.action(), rec.outcome(),
					rec.correlationId(), rec.sessionId(), rec.nodeId(), labelsNode(rec.nodeLabels()), rec.sourceIp(),
					rec.accessModel(), rec.capabilities(), detailNode(rec.detail(), null, null));
			unchained.add(new AuditEvent(created.id(), created.occurredAt(), created.actor(), created.subject(),
					created.action(), created.outcome(), created.correlationId(), created.sessionId(), created.nodeId(),
					created.nodeLabels(), created.sourceIp(), created.accessModel(), created.capabilities(),
					created.detail(), null, null, 0L, Instant.now(), null));
		}
		Mono<List<AuditEvent>> chainedInsert = db.sql("SELECT pg_advisory_xact_lock(:k)").bind("k", CHAIN_LOCK).fetch()
				.rowsUpdated()
				.then(db.sql(LATEST_HASH).map((row, meta) -> row.get("record_hash", String.class)).first()
						.defaultIfEmpty(AuditRecordHash.GENESIS))
				.flatMap(prevHash -> allocateSeq(unchained.size()).flatMap(seqs -> {
					List<AuditEvent> chained = AuditRecordHash.chain(prevHash, unchained);
					return insertBatch(chained, seqs).thenReturn(chained);
				})).flatMap(chained -> Flux.fromIterable(chained).concatMap(this::forwardAfterCommit).then()
						.thenReturn(chained));
		return tx.transactional(chainedInsert).then();
	}

	private Mono<List<Long>> allocateSeq(int count) {
		return db.sql(ALLOCATE_SEQ).bind(0, count).map((row, meta) -> row.get("seq", Long.class)).all().sort()
				.collectList()
				.flatMap(seqs -> seqs.size() == count
						? Mono.just(seqs)
						: Mono.error(new IllegalStateException(
								"allocated " + seqs.size() + " audit sequence values for " + count + " events")));
	}

	private Mono<Void> insertBatch(List<AuditEvent> chained, List<Long> seqs) {
		return Flux.range(0, (chained.size() + BATCH_ROWS - 1) / BATCH_ROWS).concatMap(chunk -> {
			int from = chunk * BATCH_ROWS;
			int to = Math.min(from + BATCH_ROWS, chained.size());
			StringBuilder sql = new StringBuilder(BATCH_INSERT_PREFIX);
			List<Object> values = new ArrayList<>((to - from) * BATCH_COLUMNS);
			for (int i = from; i < to; i++) {
				int base = (i - from) * BATCH_COLUMNS;
				sql.append(i == from ? "(" : ", (");
				for (int column = 1; column <= BATCH_COLUMNS; column++) {
					sql.append(column == 1 ? "$" : ", $").append(base + column);
				}
				sql.append(')');
				addRow(values, chained.get(i), seqs.get(i));
			}
			return db.sql(sql.toString()).bindValues(values).fetch().rowsUpdated();
		}).then();
	}

	// Column order of BATCH_INSERT_PREFIX. A null is bound with its column's type,
	// the jsonb columns through the same serialization the entity converter uses.
	private void addRow(List<Object> values, AuditEvent event, long seq) {
		values.add(event.id());
		values.add(seq);
		values.add(event.occurredAt());
		values.add(event.actor());
		values.add(nullable(event.subject(), String.class));
		values.add(event.action());
		values.add(event.outcome());
		values.add(nullable(event.correlationId(), UUID.class));
		values.add(nullable(event.sessionId(), UUID.class));
		values.add(nullable(event.nodeId(), UUID.class));
		values.add(nullable(json(event.nodeLabels()), Json.class));
		values.add(nullable(event.sourceIp(), String.class));
		values.add(nullable(event.accessModel(), String.class));
		values.add(nullable(event.capabilities() == null ? null : event.capabilities().toArray(String[]::new),
				String[].class));
		values.add(nullable(json(event.detail()), Json.class));
		values.add(event.prevHash());
		values.add(event.recordHash());
		values.add(event.version());
		values.add(event.createdAt());
	}

	private Json json(JsonNode node) {
		if (node == null) {
			return null;
		}
		try {
			return Json.of(objectMapper.writeValueAsBytes(node));
		} catch (JacksonException e) {
			throw new IllegalArgumentException("Failed to serialize JsonNode to jsonb", e);
		}
	}

	private static Object nullable(Object value, Class<?> type) {
		return value == null ? Parameters.in(type) : value;
	}

	// The insert runs REQUIRED: inside a caller's transaction (a lock create, a JIT
	// revoke) its own transactional() only joins, and nothing is committed when it
	// returns. Forwarding then would ship a chain hash the caller can still roll
	// back - a record in the SIEM that the database never holds, and a fork in the
	// chain the SIEM verifies. So the forward is registered on whichever
	// transaction is current and runs only once that transaction - the outermost -
	// has committed; a rollback forwards nothing. Synchronizations run one after
	// another in registration order, so one transaction's events are forwarded in
	// the order they were chained.
	private Mono<Void> forwardAfterCommit(AuditEvent saved) {
		return TransactionSynchronizationManager.forCurrentTransaction()
				.doOnNext(synchronization -> synchronization.registerSynchronization(new ForwardAfterCommit(saved)))
				.then();
	}

	private final class ForwardAfterCommit implements TransactionSynchronization {

		private final AuditEvent event;

		ForwardAfterCommit(AuditEvent event) {
			this.event = event;
		}

		// Never errors: an afterCommit failure would surface to the caller as a
		// failure of an action that has in fact committed.
		@Override
		public Mono<Void> afterCommit() {
			return Mono.defer(() -> forwarder.forward(event)).timeout(FORWARD_TIMEOUT).onErrorResume(error -> {
				LOG.warn("audit off-box forward failed for {} (event is committed): {}", event.id(), error.toString());
				return Mono.empty();
			});
		}
	}

	@Override
	public Mono<AuditPage> search(AuditQuery query) {
		int pageSize = CursorPages.clamp(query.limit());
		UUID afterId = CursorPages.decodeCursor(query.cursor());
		AuditSearchSql.Built built = AuditSearchSql.build(query, afterId, pageSize + 1, objectMapper, identities);
		DatabaseClient.GenericExecuteSpec spec = db.sql(built.sql());
		for (Map.Entry<String, Object> param : built.params().entrySet()) {
			spec = spec.bind(param.getKey(), param.getValue());
		}
		return spec.map((row, meta) -> row.get("id", UUID.class)).all().collectList().flatMap(ids -> {
			boolean more = ids.size() > pageSize;
			List<UUID> pageIds = more ? List.copyOf(ids.subList(0, pageSize)) : ids;
			String next = more ? CursorPages.encodeCursor(pageIds.get(pageIds.size() - 1)) : null;
			if (pageIds.isEmpty()) {
				return Mono.just(new AuditPage(List.of(), null));
			}
			return events.findAllById(pageIds).collectMap(AuditEvent::id, Function.identity()).map(byId -> {
				// findAllById order is unspecified; restore the keyset (newest-first) order.
				List<AuditEvent> ordered = pageIds.stream().map(byId::get).filter(java.util.Objects::nonNull)
						.collect(Collectors.toList());
				return new AuditPage(ordered, next);
			});
		});
	}

	@Override
	public Mono<AuditEvent> findById(UUID id) {
		return events.findById(id);
	}

	@Override
	public Mono<AuditChainVerifier.Result> verifyChain() {
		return events.findChainOrdered().collectList().map(AuditChainVerifier::verify);
	}
}
