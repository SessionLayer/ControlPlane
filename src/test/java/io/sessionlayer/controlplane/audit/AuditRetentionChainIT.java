package io.sessionlayer.controlplane.audit;

import static org.assertj.core.api.Assertions.assertThat;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.r2dbc.spi.ConnectionFactories;
import io.r2dbc.spi.ConnectionFactoryOptions;
import io.sessionlayer.controlplane.audit.AuditChainVerifier.Anchor;
import io.sessionlayer.controlplane.audit.AuditChainVerifier.Reason;
import io.sessionlayer.controlplane.audit.AuditChainVerifier.Result;
import io.sessionlayer.controlplane.audit.AuditEventStore.ChainPage;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import io.sessionlayer.controlplane.support.TestImages;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.reactive.TransactionalOperator;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import reactor.test.StepVerifier;
import tools.jackson.databind.ObjectMapper;

/**
 * W-85: the audit chain survives retention as a verifiable suffix, and what is
 * not the Control Plane's own writing is found.
 *
 * <p>
 * One scenario, in order, on a database of its own (a prune of chained rows and
 * deliberate tampering would break every other chain test): replicas straddle a
 * month boundary with lagging clocks; retention drops the older month and
 * records itself in the chain; the retained chain verifies from its first row,
 * anchored on that record, in one walk or in pages; then a backdated append, a
 * mutated row and a silent owner-level partition drop are each reported. The
 * context closes with the class.
 */
@Testcontainers
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE, properties = {
		"sessionlayer.coldstart.enabled=false", "sessionlayer.bootstrap.enabled=false",
		"sessionlayer.mtls.server.enabled=false", "sessionlayer.ca.local.allow-dev-kek=true",
		"sessionlayer.audit.partition-maintenance.enabled=false", "sessionlayer.auth.maintenance.enabled=false"})
class AuditRetentionChainIT {

	@Container
	static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(TestImages.postgres())
			.withDatabaseName("sessionlayer").withUsername("sessionlayer").withPassword("sessionlayer");

	@DynamicPropertySource
	static void dataSources(DynamicPropertyRegistry registry) {
		registry.add("spring.r2dbc.url", () -> String.format("r2dbc:postgresql://%s:%d/%s", POSTGRES.getHost(),
				POSTGRES.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT), POSTGRES.getDatabaseName()));
		registry.add("spring.r2dbc.username", () -> "cp_runtime");
		registry.add("spring.r2dbc.password", () -> "cp_runtime");
		registry.add("spring.flyway.url", POSTGRES::getJdbcUrl);
		registry.add("spring.flyway.user", POSTGRES::getUsername);
		registry.add("spring.flyway.password", POSTGRES::getPassword);
		registry.add("spring.flyway.placeholders.cpRuntimePassword", () -> "cp_runtime");
	}

	@Autowired
	private AuditEventRepository events;
	@Autowired
	private ObjectMapper objectMapper;
	@Autowired
	private DatabaseClient db;
	@Autowired
	private TransactionalOperator tx;
	@Autowired
	private AuditForwarder forwarder;
	@Autowired
	private IdentityMatching identities;

	private final SimpleMeterRegistry meters = new SimpleMeterRegistry();

	@Test
	void theRetainedChainVerifiesFromItsAnchorAndWhatTheControlPlaneDidNotWriteIsFound() {
		assertThat(events.findChainOrdered().collectList().block()).as("a fresh chain").isEmpty();
		// Outside the default 365-day retention window, which the prune enforces.
		YearMonth dropped = YearMonth.now(ZoneOffset.UTC).minusMonths(15);
		YearMonth retained = dropped.plusMonths(1);
		ensurePartition(dropped);
		ensurePartition(retained);
		Instant boundary = monthStart(retained);

		// Replicas straddle the month boundary. "behind" is 20 ms behind "ahead",
		// "farBehind" an hour: both are stamped with the head's time.
		PostgresAuditEventStore early = replicaAt(boundary.minus(Duration.ofHours(1)));
		PostgresAuditEventStore ahead = replicaAt(boundary.plusMillis(10));
		PostgresAuditEventStore behind = replicaAt(boundary.minusMillis(10));
		PostgresAuditEventStore farBehind = replicaAt(boundary.minus(Duration.ofHours(1)));
		write(early, "old-1");
		write(early, "old-2");
		write(ahead, "kept-1");
		write(behind, "kept-2");
		write(ahead, "kept-3");
		behind.recordAll(List
				.of(AuditEventStore.AuditRecord.of("kept-4", null, "retention.probe", "success", null, null, Map.of())))
				.block();
		write(farBehind, "kept-5");

		Map<String, AuditEvent> byActor = events.findChainOrdered().collectList().block().stream()
				.collect(Collectors.toMap(AuditEvent::actor, Function.identity()));
		Instant kept1At = byActor.get("kept-1").occurredAt();
		assertThat(byActor.get("kept-2").occurredAt()).as("a lagging writer").isEqualTo(kept1At);
		assertThat(byActor.get("kept-4").occurredAt()).as("a lagging batch").isEqualTo(kept1At);
		assertThat(byActor.get("kept-5").occurredAt()).as("an hour behind, no exception").isEqualTo(kept1At);
		for (String actor : List.of("kept-1", "kept-2", "kept-3", "kept-4", "kept-5")) {
			assertThat(partitionOf(byActor.get(actor))).as(actor).isEqualTo("runtime." + partition(retained));
		}
		assertThat(partitionOf(byActor.get("old-2"))).isEqualTo("runtime." + partition(dropped));
		assertThat(clockBehind(false)).as("kept-2 and kept-4").isEqualTo(2.0);
		assertThat(clockBehind(true)).as("kept-5, over the threshold").isEqualTo(1.0);
		Result beforePrune = early.verifyChain().block();
		assertThat(beforePrune.valid()).as(beforePrune.failure()).isTrue();
		assertThat(beforePrune.anchor()).isEqualTo(Anchor.GENESIS);

		// Retention drops the older month and records itself in the chain.
		List<String> pruned = owner().sql("SELECT unnest(runtime.audit_prune_before($1)) AS name").bind(0, boundary)
				.map(row -> row.get("name", String.class)).all().collectList().block();
		assertThat(pruned).contains(partition(dropped)).doesNotContain(partition(retained));
		AuditEvent prune = events.findNewestByAction(AuditChainVerifier.PRUNE_ACTION).block();
		assertThat(prune.actor()).isEqualTo("db:sessionlayer");
		assertThat(prune.detail().get("boundary_seq").asString()).isEqualTo(byActor.get("kept-1").seq().toString());
		assertThat(prune.detail().get("boundary_record_hash").asString()).isEqualTo(byActor.get("kept-1").recordHash());

		// The retained chain verifies from its anchored first row, and the
		// database's own audit.prune row recomputes to its hash.
		Result afterPrune = early.verifyChain().block();
		assertThat(afterPrune.valid()).as(afterPrune.failure()).isTrue();
		assertThat(afterPrune.anchor()).isEqualTo(Anchor.PRUNE_BOUNDARY);
		assertThat(afterPrune.first().actor()).isEqualTo("kept-1");
		assertThat(afterPrune.rows()).isEqualTo(6);
		assertThat(afterPrune.head().id()).isEqualTo(prune.id());

		// The same walk in pages, each anchored on the previous page's head.
		ChainPage first = early.verifyChain(null, null, 2).block();
		assertThat(first.result().valid()).isTrue();
		assertThat(first.complete()).isFalse();
		AuditEvent pageHead = first.result().head();
		assertThat(pageHead.actor()).isEqualTo("kept-2");
		ChainPage rest = early.verifyChain(pageHead.seq(), pageHead.recordHash(), 100).block();
		assertThat(rest.result().valid()).as(rest.result().failure()).isTrue();
		assertThat(rest.result().anchor()).isEqualTo(Anchor.CHECKPOINT);
		assertThat(rest.complete()).isTrue();
		assertThat(rest.result().rows()).isEqualTo(5);
		assertThat(early.verifyChain(pageHead.seq(), "0".repeat(64), 100).block().result().reason())
				.isEqualTo(Reason.CHECKPOINT_MISMATCH);
		assertThat(early.verifyChain(byActor.get("old-1").seq(), byActor.get("old-1").recordHash(), 100).block()
				.result().reason()).as("a checkpoint the prune dropped").isEqualTo(Reason.CHECKPOINT_NOT_FOUND);

		// A correctly chained row appended with an earlier occurred_at, as a holder
		// of the runtime credential could: the Control Plane never writes one.
		AuditEvent backdated = AuditChainTestSupport
				.appendChained(db, tx, events, AuditEvent.create(boundary.plus(Duration.ofMinutes(1)), "backdated",
						null, "policy.update", "success", null, null, null, null, null, null, null, null))
				.block();
		Result afterBackdate = early.verifyChain().block();
		assertThat(afterBackdate.reason()).isEqualTo(Reason.OCCURRED_AT_DECREASING);
		assertThat(afterBackdate.failedAt().id()).isEqualTo(backdated.id());

		// A mutated retained row is found first, being earlier in the chain.
		AuditEvent victim = byActor.get("kept-3");
		owner().sql("BEGIN; SET LOCAL session_replication_role = replica; "
				+ "UPDATE runtime.audit_event SET actor = 'mallory' WHERE id = '" + victim.id() + "'; COMMIT;").then()
				.block();
		Result afterTamper = early.verifyChain().block();
		assertThat(afterTamper.reason()).isEqualTo(Reason.RECORD_HASH_MISMATCH);
		assertThat(afterTamper.failedAt().id()).isEqualTo(victim.id());
		assertThat(afterTamper.rows()).isEqualTo(2);

		// The owner drops the retained month outside the prune function: nothing
		// records it, and the oldest row is no longer the recorded boundary.
		owner().sql("ALTER TABLE runtime.audit_event DETACH PARTITION runtime." + partition(retained)
				+ "; DROP TABLE runtime." + partition(retained) + ";").then().block();
		Result afterSilentDrop = early.verifyChain().block();
		assertThat(afterSilentDrop.reason()).isEqualTo(Reason.PRUNE_BOUNDARY_MISMATCH);
		assertThat(afterSilentDrop.failedAt().id()).isEqualTo(prune.id());

		// Last, since a future row lifts every later stamp: rows route to future
		// partitions too.
		YearMonth future = YearMonth.now(ZoneOffset.UTC).plusMonths(2);
		ensurePartition(future);
		write(replicaAt(future.atDay(15).atStartOfDay(ZoneOffset.UTC).toInstant()), "future");
		AuditEvent futureRow = events.findHead().block();
		assertThat(futureRow.actor()).isEqualTo("future");
		assertThat(partitionOf(futureRow)).isEqualTo("runtime." + partition(future));
	}

	/**
	 * W-85: the prune's floor is audit_retention_days, so the database lets only
	 * its owner shorten it; the runtime role may keep or lengthen it.
	 */
	@Test
	void onlyTheDatabaseOwnerShortensAuditRetention() {
		owner().sql("INSERT INTO config.operator_settings (id) VALUES (gen_random_uuid()) ON CONFLICT (singleton) "
				+ "DO NOTHING").then().block();
		Integer before = retentionDays();

		StepVerifier
				.create(db.sql("UPDATE config.operator_settings SET audit_retention_days = :d").bind("d", before - 1)
						.then())
				.verifyErrorMatches(e -> NestedExceptionUtils.getMostSpecificCause(e).getMessage()
						.contains("audit_retention_days only grows"));
		assertThat(retentionDays()).isEqualTo(before);

		db.sql("UPDATE config.operator_settings SET audit_retention_days = :d").bind("d", before + 35).then().block();
		assertThat(retentionDays()).isEqualTo(before + 35);
		owner().sql("UPDATE config.operator_settings SET audit_retention_days = $1").bind(0, before).then().block();
		assertThat(retentionDays()).isEqualTo(before);
	}

	/**
	 * The recording knobs move one way only in the database too: retention grows,
	 * and the default WORM mode moves from governance to compliance, never back,
	 * except by the owner.
	 */
	@Test
	void onlyTheDatabaseOwnerWeakensRecordingRetentionOrWormMode() {
		owner().sql("INSERT INTO config.operator_settings (id) VALUES (gen_random_uuid()) ON CONFLICT (singleton) "
				+ "DO NOTHING").then().block();
		owner().sql("UPDATE config.operator_settings SET recording_retention_days = 365, "
				+ "default_worm_mode = 'governance'").then().block();

		StepVerifier.create(db.sql("UPDATE config.operator_settings SET recording_retention_days = 364").then())
				.verifyErrorMatches(e -> NestedExceptionUtils.getMostSpecificCause(e).getMessage()
						.contains("recording_retention_days only grows"));
		db.sql("UPDATE config.operator_settings SET recording_retention_days = 400").then().block();
		assertThat(setting("recording_retention_days", Integer.class)).isEqualTo(400);

		db.sql("UPDATE config.operator_settings SET default_worm_mode = 'compliance'").then().block();
		StepVerifier.create(db.sql("UPDATE config.operator_settings SET default_worm_mode = 'governance'").then())
				.verifyErrorMatches(e -> NestedExceptionUtils.getMostSpecificCause(e).getMessage()
						.contains("default_worm_mode only moves from governance to compliance"));
		assertThat(setting("default_worm_mode", String.class)).isEqualTo("compliance");

		owner().sql("UPDATE config.operator_settings SET recording_retention_days = 365, "
				+ "default_worm_mode = 'governance'").then().block();
		assertThat(setting("recording_retention_days", Integer.class)).isEqualTo(365);
		assertThat(setting("default_worm_mode", String.class)).isEqualTo("governance");
	}

	/**
	 * The ratchet cannot be sidestepped by replacing the row: the runtime role may
	 * not delete the singleton, and a row it inserts (only possible when none
	 * exists) may not start below the shipped retention defaults.
	 */
	@Test
	void aDeleteThenInsertDowngradeIsRefused() {
		owner().sql("INSERT INTO config.operator_settings (id) VALUES (gen_random_uuid()) ON CONFLICT (singleton) "
				+ "DO NOTHING").then().block();
		owner().sql("UPDATE config.operator_settings SET default_worm_mode = 'compliance'").then().block();

		StepVerifier.create(db.sql("DELETE FROM config.operator_settings").then()).verifyErrorMatches(
				e -> NestedExceptionUtils.getMostSpecificCause(e).getMessage().contains("permission denied"));
		assertThat(setting("default_worm_mode", String.class)).isEqualTo("compliance");

		// Were the row gone (only the owner can remove it), a weaker one may not
		// take its place; the defaults may.
		owner().sql("DELETE FROM config.operator_settings").then().block();
		StepVerifier
				.create(db.sql("INSERT INTO config.operator_settings (id, audit_retention_days, "
						+ "recording_retention_days) VALUES (gen_random_uuid(), 1, 1)").then())
				.verifyErrorMatches(e -> NestedExceptionUtils.getMostSpecificCause(e).getMessage()
						.contains("no less than 365 days"));
		db.sql("INSERT INTO config.operator_settings (id) VALUES (gen_random_uuid())").then().block();
		assertThat(setting("audit_retention_days", Integer.class)).isEqualTo(365);
		assertThat(setting("default_worm_mode", String.class)).isEqualTo("governance");
	}

	private <T> T setting(String column, Class<T> type) {
		return db.sql("SELECT " + column + " FROM config.operator_settings").map(row -> row.get(column, type)).one()
				.block();
	}

	private Integer retentionDays() {
		return db.sql("SELECT audit_retention_days FROM config.operator_settings")
				.map(row -> row.get("audit_retention_days", Integer.class)).one().block();
	}

	private PostgresAuditEventStore replicaAt(Instant now) {
		return new PostgresAuditEventStore(events, objectMapper, db, tx, forwarder, identities, meters,
				Clock.fixed(now, ZoneOffset.UTC));
	}

	private double clockBehind(boolean overThreshold) {
		return meters.get(PostgresAuditEventStore.CLOCK_BEHIND)
				.tag(PostgresAuditEventStore.TAG_OVER_THRESHOLD, Boolean.toString(overThreshold)).counter().count();
	}

	private static void write(PostgresAuditEventStore store, String actor) {
		store.record(actor, null, "retention.probe", "success", null, null, Map.of()).block();
	}

	private static void ensurePartition(YearMonth month) {
		owner().sql("SELECT runtime.audit_ensure_partition($1)").bind(0, month.atDay(1)).fetch().one().block();
	}

	/** The partition's lower bound, as Postgres computed it. */
	private static Instant monthStart(YearMonth month) {
		return owner().sql("SELECT date_trunc('month', $1::date)::timestamptz AS t").bind(0, month.atDay(1))
				.map(row -> row.get("t", Instant.class)).one().block();
	}

	private String partitionOf(AuditEvent event) {
		return db.sql("SELECT tableoid::regclass::text AS part FROM runtime.audit_event WHERE id = $1")
				.bind(0, event.id()).map(row -> row.get("part", String.class)).one().block();
	}

	private static String partition(YearMonth month) {
		return "audit_event_" + month.format(DateTimeFormatter.ofPattern("yyyyMM"));
	}

	private static DatabaseClient owner() {
		return DatabaseClient.create(ConnectionFactories.get(ConnectionFactoryOptions.builder()
				.option(ConnectionFactoryOptions.DRIVER, "postgresql")
				.option(ConnectionFactoryOptions.HOST, POSTGRES.getHost())
				.option(ConnectionFactoryOptions.PORT, POSTGRES.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT))
				.option(ConnectionFactoryOptions.DATABASE, POSTGRES.getDatabaseName())
				.option(ConnectionFactoryOptions.USER, POSTGRES.getUsername())
				.option(ConnectionFactoryOptions.PASSWORD, POSTGRES.getPassword()).build()));
	}
}
