package io.sessionlayer.controlplane.audit;

import static org.assertj.core.api.Assertions.assertThat;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.r2dbc.spi.ConnectionFactories;
import io.r2dbc.spi.ConnectionFactoryOptions;
import io.sessionlayer.controlplane.audit.AuditChainVerifier.Reason;
import io.sessionlayer.controlplane.audit.AuditChainVerifier.Result;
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
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.reactive.TransactionalOperator;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.ObjectMapper;

/**
 * W-85: after retention drops the oldest audit partition, the retained chain
 * verifies from its first row, and a mutated row is still found.
 *
 * <p>
 * The drop happens at a month boundary that two replicas straddle: one
 * replica's clock is just past it, the other's just before it and behind. Its
 * row is stamped no earlier than the row it follows, so it lands in the
 * retained partition with its neighbours; stamped with its own clock, it would
 * sit in the dropped partition, and the drop would cut a hole in the chain
 * rather than a prefix. A database of its own, because a prune of chained rows
 * changes what every other chain test sees; the context closes with the class.
 */
@Testcontainers
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE, properties = {
		"sessionlayer.coldstart.enabled=false", "sessionlayer.bootstrap.enabled=false",
		"sessionlayer.mtls.server.enabled=false", "sessionlayer.ca.local.allow-dev-kek=true",
		"sessionlayer.audit.partition-maintenance.enabled=false", "sessionlayer.auth.maintenance.enabled=false"})
class AuditRetentionChainIT {

	@Container
	static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(TestImages.POSTGRES)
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
	void theRetainedChainVerifiesFromItsFirstRowAndAMutatedRowIsFound() {
		assertThat(events.findChainOrdered().collectList().block()).as("a fresh chain").isEmpty();
		YearMonth dropped = YearMonth.now(ZoneOffset.UTC).minusMonths(3);
		YearMonth retained = dropped.plusMonths(1);
		ensurePartition(dropped);
		ensurePartition(retained);
		Instant boundary = monthStart(retained);

		PostgresAuditEventStore early = replicaAt(boundary.minus(Duration.ofHours(1)));
		PostgresAuditEventStore ahead = replicaAt(boundary.plusMillis(10));
		PostgresAuditEventStore behind = replicaAt(boundary.minusMillis(10));
		write(early, "old-1");
		write(early, "old-2");
		write(ahead, "kept-1");
		write(behind, "kept-2");
		write(ahead, "kept-3");
		behind.recordAll(List
				.of(AuditEventStore.AuditRecord.of("kept-4", null, "retention.probe", "success", null, null, Map.of())))
				.block();
		Map<String, AuditEvent> byActor = events.findChainOrdered().collectList().block().stream()
				.collect(Collectors.toMap(AuditEvent::actor, Function.identity()));
		assertThat(byActor.get("kept-2").occurredAt()).as("stamped no earlier than the row it follows")
				.isEqualTo(byActor.get("kept-1").occurredAt());
		assertThat(byActor.get("kept-4").occurredAt()).as("a batch too").isEqualTo(byActor.get("kept-3").occurredAt());
		assertThat(partitionOf(byActor.get("kept-2"))).isEqualTo("runtime." + partition(retained));
		assertThat(partitionOf(byActor.get("kept-4"))).isEqualTo("runtime." + partition(retained));
		assertThat(partitionOf(byActor.get("old-2"))).isEqualTo("runtime." + partition(dropped));
		assertThat(early.verifyChain().block().startsAtGenesis()).isTrue();

		List<String> pruned = owner().sql("SELECT unnest(runtime.audit_prune_before($1)) AS name").bind(0, boundary)
				.map(row -> row.get("name", String.class)).all().collectList().block();
		assertThat(pruned).contains(partition(dropped)).doesNotContain(partition(retained));

		Result afterPrune = early.verifyChain().block();
		assertThat(afterPrune.valid()).as("after the prune: %s", afterPrune.failure()).isTrue();
		assertThat(afterPrune.startsAtGenesis()).isFalse();
		assertThat(afterPrune.first().actor()).isEqualTo("kept-1");
		assertThat(afterPrune.rows()).isEqualTo(4);
		assertThat(afterPrune.head().actor()).isEqualTo("kept-4");

		AuditEvent victim = byActor.get("kept-3");
		owner().sql("BEGIN; SET LOCAL session_replication_role = replica; "
				+ "UPDATE runtime.audit_event SET actor = 'mallory' WHERE id = '" + victim.id() + "'; COMMIT;").then()
				.block();

		Result afterTamper = early.verifyChain().block();
		assertThat(afterTamper.valid()).isFalse();
		assertThat(afterTamper.reason()).isEqualTo(Reason.RECORD_HASH_MISMATCH);
		assertThat(afterTamper.failedAt().id()).isEqualTo(victim.id());
		assertThat(afterTamper.rows()).isEqualTo(2);

		// kept-2 and kept-4 were lifted to the head. A writer an hour behind is past
		// the limit: it keeps its own time and counts for the AuditClockSkew alert.
		assertThat(clockBehind("head")).isEqualTo(2.0);
		assertThat(clockBehind("own")).isZero();
		write(early, "late");
		assertThat(clockBehind("own")).isEqualTo(1.0);
	}

	private double clockBehind(String stamped) {
		return meters.get(PostgresAuditEventStore.CLOCK_BEHIND).tag(PostgresAuditEventStore.TAG_STAMPED, stamped)
				.counter().count();
	}

	private PostgresAuditEventStore replicaAt(Instant now) {
		return new PostgresAuditEventStore(events, objectMapper, db, tx, forwarder, identities, meters,
				Clock.fixed(now, ZoneOffset.UTC));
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
