package io.sessionlayer.controlplane.audit;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.r2dbc.postgresql.codec.Json;
import io.r2dbc.spi.Parameters;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import io.sessionlayer.controlplane.web.CursorPages;
import io.sessionlayer.controlplane.web.RequestDeadlineProperties;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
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

	static final long CHAIN_LOCK = 0x53_4C_5F_41_55_44_5F_43L;

	private static final Duration FORWARD_TIMEOUT = Duration.ofSeconds(5);

	private static final String CHAIN_HEAD = "SELECT record_hash, occurred_at FROM runtime.audit_event "
			+ "WHERE record_hash IS NOT NULL ORDER BY seq DESC LIMIT 1";

	/**
	 * A writer whose clock is further behind the chain head than this is counted as
	 * skewed and logged: its appends are still stamped with the head's time, which
	 * is then that far from its own.
	 */
	static final Duration CLOCK_SKEW_THRESHOLD = Duration.ofSeconds(1);

	private static final long SKEW_WARNING_INTERVAL_NANOS = Duration.ofMinutes(1).toNanos();

	/**
	 * {@code sessionlayer_audit_append_clock_behind_total{over_threshold}}: appends
	 * whose writer's clock was behind the chain head, so they were stamped with the
	 * head's time; {@code over_threshold="true"} when by more than
	 * {@link #CLOCK_SKEW_THRESHOLD} (what the shipped {@code AuditClockSkew} rule
	 * alerts on).
	 */
	static final String CLOCK_BEHIND = "sessionlayer.audit.append.clock_behind";
	static final String TAG_OVER_THRESHOLD = "over_threshold";

	// The identity sequence behind audit_event.seq (V1__baseline.sql, CACHE 1).
	private static final String ALLOCATE_SEQ = "SELECT nextval('runtime.audit_event_seq_seq') AS seq "
			+ "FROM generate_series(1, $1)";

	private static final String BATCH_INSERT_PREFIX = "INSERT INTO runtime.audit_event (id, seq, occurred_at, actor, "
			+ "subject, action, outcome, correlation_id, session_id, node_id, node_labels, source_ip, access_model, "
			+ "capabilities, detail, prev_hash, record_hash, version, created_at) OVERRIDING SYSTEM VALUE VALUES ";

	private static final int BATCH_COLUMNS = 19;

	// Rows per INSERT: 1000 x 19 parameters stays well under the protocol's 65535.
	static final int BATCH_ROWS = 1000;

	/**
	 * The share of its request deadline a chain verification page may spend
	 * walking. Past it the page stops where it has got to and answers
	 * {@code complete: false} with its head, the anchor of the next page, so a big
	 * page on a slow host pages instead of failing; the rest of the deadline is
	 * left for the audit row and the response.
	 */
	static final double PAGE_TIME_SHARE = 0.8;

	/**
	 * Rows a page verifies however long they take: its first row and one more, so
	 * that the next page, which starts at this one's head, always starts further
	 * on.
	 */
	static final int MIN_PAGE_ROWS = 2;

	private final AuditEventRepository events;
	private final ObjectMapper objectMapper;
	private final DatabaseClient db;
	private final TransactionalOperator tx;
	private final AuditForwarder forwarder;
	private final IdentityMatching identities;
	private final Clock clock;
	private final Duration walkDeadline;
	private final Duration pageBudget;
	private final AtomicLong lastSkewWarning = new AtomicLong(System.nanoTime() - SKEW_WARNING_INTERVAL_NANOS);
	private final Counter behindWithinThreshold;
	private final Counter behindOverThreshold;

	@Autowired
	public PostgresAuditEventStore(AuditEventRepository events, ObjectMapper objectMapper, DatabaseClient db,
			TransactionalOperator tx, AuditForwarder forwarder, IdentityMatching identities, MeterRegistry meters,
			RequestDeadlineProperties deadline) {
		this(events, objectMapper, db, tx, forwarder, identities, meters, Clock.systemUTC(),
				deadline.getRequestTimeout(), pageBudget(deadline.getRequestTimeout()));
	}

	PostgresAuditEventStore(AuditEventRepository events, ObjectMapper objectMapper, DatabaseClient db,
			TransactionalOperator tx, AuditForwarder forwarder, IdentityMatching identities, MeterRegistry meters,
			Clock clock) {
		this(events, objectMapper, db, tx, forwarder, identities, meters, clock,
				new RequestDeadlineProperties().getRequestTimeout(),
				pageBudget(new RequestDeadlineProperties().getRequestTimeout()));
	}

	/**
	 * With the walk's two bounds explicit: {@code walkDeadline}, past which
	 * Postgres ends a page's read, and {@code pageBudget}, past which the walk
	 * stops and answers what it has verified.
	 */
	PostgresAuditEventStore(AuditEventRepository events, ObjectMapper objectMapper, DatabaseClient db,
			TransactionalOperator tx, AuditForwarder forwarder, IdentityMatching identities, MeterRegistry meters,
			Clock clock, Duration walkDeadline, Duration pageBudget) {
		this.walkDeadline = walkDeadline;
		this.pageBudget = pageBudget;
		this.events = events;
		this.objectMapper = objectMapper;
		this.db = db;
		this.tx = tx;
		this.forwarder = forwarder;
		this.identities = identities;
		this.clock = clock;
		// Both series exist at zero from startup, so the first lagging append after
		// a restart is an increase() the alert sees.
		this.behindWithinThreshold = clockBehind(meters, false);
		this.behindOverThreshold = clockBehind(meters, true);
	}

	static Duration pageBudget(Duration requestDeadline) {
		return Duration.ofNanos((long) (requestDeadline.toNanos() * PAGE_TIME_SHARE));
	}

	private static Counter clockBehind(MeterRegistry meters, boolean overThreshold) {
		return Counter.builder(CLOCK_BEHIND).tag(TAG_OVER_THRESHOLD, Boolean.toString(overThreshold))
				.description("Audit appends stamped with the newest audit event's time because the writer's clock "
						+ "was behind it")
				.register(meters);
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
		// occurred_at is stamped under the chain lock (appendTime).
		AuditEvent unstamped = AuditEvent.create(null, rec.actor(), rec.subject(), rec.action(), rec.outcome(),
				rec.correlationId(), rec.sessionId(), rec.nodeId(), labelsNode(rec.nodeLabels()), rec.sourceIp(),
				rec.accessModel(), rec.capabilities(), detailNode);
		Mono<AuditEvent> chainedInsert = db.sql("SELECT pg_advisory_xact_lock(:k)").bind("k", CHAIN_LOCK).fetch()
				.rowsUpdated().then(chainHead()).flatMap(head -> {
					AuditEvent event = unstamped.withOccurredAt(appendTime(head));
					return events.save(
							event.withChain(head.recordHash(), AuditRecordHash.recordHash(head.recordHash(), event)));
				}).flatMap(saved -> forwardAfterCommit(saved).thenReturn(saved));
		return tx.transactional(chainedInsert).then();
	}

	private record ChainHead(String recordHash, Instant occurredAt) {
	}

	private Mono<ChainHead> chainHead() {
		return db.sql(CHAIN_HEAD)
				.map((row, meta) -> new ChainHead(row.get("record_hash", String.class),
						row.get("occurred_at", Instant.class)))
				.first().defaultIfEmpty(new ChainHead(AuditRecordHash.GENESIS, null));
	}

	/**
	 * The occurred_at of a row appended after {@code head}, read under the chain
	 * lock: the writer's clock, but never before the head's own occurred_at.
	 *
	 * <p>
	 * Chain order is seq order, and retention drops whole occurred_at partitions.
	 * If occurred_at ran backwards along the chain - a replica whose clock is
	 * behind another's, writing just after a month boundary - a row would land in
	 * the older partition while its predecessor sits in the newer one, and dropping
	 * the older partition would cut a hole in the retained chain rather than a
	 * prefix. Non-decreasing occurred_at also lets the verifier treat a backdated
	 * row as one the Control Plane did not write. There is no exception: a writer
	 * far behind still takes the head's time, and is counted and logged, because a
	 * skewed clock is an operational fault while a cut chain is a false tamper
	 * alarm. Truncated to microseconds so the value hashed is the value that
	 * round-trips from the timestamptz column.
	 */
	private Instant appendTime(ChainHead head) {
		Instant now = clock.instant().truncatedTo(ChronoUnit.MICROS);
		if (head.occurredAt() == null || !now.isBefore(head.occurredAt())) {
			return now;
		}
		Duration behind = Duration.between(now, head.occurredAt());
		if (behind.compareTo(CLOCK_SKEW_THRESHOLD) > 0) {
			behindOverThreshold.increment();
			warnClockSkew(behind);
		} else {
			behindWithinThreshold.increment();
		}
		return head.occurredAt();
	}

	static Instant notBeforeHead(Instant now, Instant headOccurredAt) {
		return headOccurredAt == null || !now.isBefore(headOccurredAt) ? now : headOccurredAt;
	}

	private void warnClockSkew(Duration behind) {
		long last = lastSkewWarning.get();
		long nanos = System.nanoTime();
		if (nanos - last >= SKEW_WARNING_INTERVAL_NANOS && lastSkewWarning.compareAndSet(last, nanos)) {
			LOG.warn("this replica's clock is {} behind the newest audit event (more than {}); its audit events are "
					+ "stamped with that event's time instead. Check clock synchronisation (NTP) on every "
					+ "Control Plane replica.", behind, CLOCK_SKEW_THRESHOLD);
		}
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
		List<AuditEvent> unstamped = new ArrayList<>(records.size());
		for (AuditRecord rec : records) {
			// version and created_at as save() stamps them: the initial version, and
			// the auditing clock. occurred_at is stamped under the chain lock.
			AuditEvent created = AuditEvent.create(null, rec.actor(), rec.subject(), rec.action(), rec.outcome(),
					rec.correlationId(), rec.sessionId(), rec.nodeId(), labelsNode(rec.nodeLabels()), rec.sourceIp(),
					rec.accessModel(), rec.capabilities(), detailNode(rec.detail(), null, null));
			unstamped.add(new AuditEvent(created.id(), created.occurredAt(), created.actor(), created.subject(),
					created.action(), created.outcome(), created.correlationId(), created.sessionId(), created.nodeId(),
					created.nodeLabels(), created.sourceIp(), created.accessModel(), created.capabilities(),
					created.detail(), null, null, 0L, Instant.now(), null));
		}
		Mono<List<AuditEvent>> chainedInsert = db.sql("SELECT pg_advisory_xact_lock(:k)").bind("k", CHAIN_LOCK).fetch()
				.rowsUpdated().then(chainHead()).flatMap(head -> allocateSeq(unstamped.size()).flatMap(seqs -> {
					Instant occurredAt = appendTime(head);
					List<AuditEvent> chained = AuditRecordHash.chain(head.recordHash(),
							unstamped.stream().map(e -> e.withOccurredAt(occurredAt)).toList());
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
		// Streamed: the walk holds two rows, not the table, and stops reading at the
		// first failure.
		return startFromOldest().flatMap(
				walk -> events.findChainOrdered().takeWhile(walk::accept).then(Mono.fromSupplier(walk::result)));
	}

	@Override
	public Mono<ChainPage> verifyChain(Long fromSeq, String checkpointHash, int maxRows) {
		if (maxRows < 1) {
			return Mono.error(new IllegalArgumentException("maxRows must be at least 1"));
		}
		if (checkpointHash != null && fromSeq == null) {
			return Mono.error(new IllegalArgumentException("a checkpoint hash needs its seq"));
		}
		Mono<AuditChainVerifier.Walk> start = fromSeq == null
				? startFromOldest()
				: Mono.just(checkpointHash == null
						? new AuditChainVerifier.Walk()
						: new AuditChainVerifier.Walk(fromSeq, checkpointHash));
		long from = fromSeq == null ? Long.MIN_VALUE : fromSeq;
		Mono<ChainPage> page = Mono.defer(() -> {
			long stopAt = System.nanoTime() + pageBudget.toNanos();
			return start.flatMap(walk -> {
				// One row past the page says whether the walk reached the head.
				AtomicLong seen = new AtomicLong();
				AtomicBoolean outOfTime = new AtomicBoolean();
				return events.findChainFrom(from, maxRows + 1).takeWhile(row -> {
					long n = seen.incrementAndGet();
					if (n > maxRows) {
						return false;
					}
					if (n > MIN_PAGE_ROWS && System.nanoTime() - stopAt >= 0) {
						outOfTime.set(true);
						return false;
					}
					return walk.accept(row);
				}).then(Mono.fromSupplier(() -> {
					AuditChainVerifier.Result result = walk.result();
					return new ChainPage(result, result.valid() && !outOfTime.get() && seen.get() <= maxRows);
				}));
			});
		});
		// The page is one SELECT of up to 50,001 rows, streamed while the walk
		// rehashes them, so it can legitimately outrun the pool's statement timeout
		// (sessionlayer.database.statement-timeout). Its own bound is the deadline of
		// the request that asked for it (sessionlayer.web.request-timeout), and the
		// walk itself stops at PAGE_TIME_SHARE of that: a page answers incomplete,
		// with its head as the next page's anchor, rather than run into the deadline.
		return tx.transactional(
				db.sql("SET LOCAL statement_timeout = " + Math.max(1, walkDeadline.toMillis())).then().then(page));
	}

	/** A walk from the oldest row, anchored by the newest prune if there is one. */
	private Mono<AuditChainVerifier.Walk> startFromOldest() {
		return events.findNewestPrune().map(AuditChainVerifier::fromOldest)
				.switchIfEmpty(Mono.fromSupplier(() -> AuditChainVerifier.fromOldest(null)));
	}
}
