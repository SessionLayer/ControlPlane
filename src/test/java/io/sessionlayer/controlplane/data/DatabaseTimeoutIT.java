package io.sessionlayer.controlplane.data;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import io.sessionlayer.controlplane.audit.AuditChainTestSupport;
import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.AbstractConfigApiIT;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The runtime pool's {@code statement_timeout} and {@code lock_timeout},
 * against the real database: short bounds here, so that a statement Postgres
 * ends at one is told apart from a request the 15-second request deadline ends.
 */
@TestPropertySource(properties = {"sessionlayer.database.statement-timeout=PT2S",
		"sessionlayer.database.lock-timeout=PT1S",
		// The forwarder logs every audit event; the chain walk test appends 20,000.
		"logging.level.audit.forward=WARN"})
class DatabaseTimeoutIT extends AbstractConfigApiIT {

	/**
	 * Well inside the request deadline (15 seconds), well past the lock timeout.
	 */
	private static final Duration BOUND = Duration.ofSeconds(6);

	/** Rows the chain walk test appends and verifies. */
	private static final int WALK_ROWS = 20_000;

	private static final JsonMapper JSON = JsonMapper.builder().build();

	@Autowired
	private DatabaseClient db;
	@Autowired
	private AuditEventStore store;

	@Test
	void pooledConnectionsCarryTheConfiguredBounds() {
		assertThat(show("statement_timeout")).isEqualTo("2s");
		assertThat(show("lock_timeout")).isEqualTo("1s");
	}

	@Test
	void postgresEndsAStatementAtTheStatementTimeout() {
		long start = System.nanoTime();
		Throwable error = catchThrowable(
				() -> db.sql("SELECT pg_sleep(30)").fetch().first().block(Duration.ofSeconds(20)));
		Duration took = Duration.ofNanos(System.nanoTime() - start);

		assertThat(DatabaseTimeouts.isTimeout(error)).as("ended by the statement timeout: %s", error).isTrue();
		assertThat(took).isLessThan(BOUND);
	}

	@Test
	void aRequestBlockedOnAHeldRowLockFailsWithinTheLockTimeout() throws Exception {
		String token = tokenWith("svc-db-timeout-" + UUID.randomUUID(), PlatformPermissions.USER_MANAGE);
		String id = createServiceAccount(token);
		// Longer than the request deadline: without the lock timeout the update would
		// wait out the whole 15 seconds, and this client would give up first.
		WebTestClient patient = client.mutate().responseTimeout(Duration.ofSeconds(20)).build();

		try (Connection holder = DriverManager.getConnection(POSTGRES.getJdbcUrl(), POSTGRES.getUsername(),
				POSTGRES.getPassword())) {
			holder.setAutoCommit(false);
			try (PreparedStatement lock = holder
					.prepareStatement("SELECT id FROM config.service_account WHERE id = ? FOR UPDATE")) {
				lock.setObject(1, UUID.fromString(id));
				try (ResultSet locked = lock.executeQuery()) {
					assertThat(locked.next()).as("the row to hold").isTrue();
				}
			}

			long start = System.nanoTime();
			patient.put().uri("/v1/service-accounts/" + id).header("Authorization", "Bearer " + token)
					.contentType(MediaType.APPLICATION_JSON).bodyValue(Map.of("description", "blocked", "version", 0))
					.exchange().expectStatus().isEqualTo(HttpStatus.GATEWAY_TIMEOUT).expectBody().jsonPath("$.status")
					.isEqualTo(504).jsonPath("$.detail").doesNotExist();
			Duration took = Duration.ofNanos(System.nanoTime() - start);

			assertThat(took).as("ended by the lock timeout, not the request deadline").isLessThan(BOUND);
			// Postgres let go of the statement too: no runtime backend is still queued
			// on the lock, holding a pooled connection.
			assertThat(runtimeBackendsWaitingOnALock()).isZero();
			holder.rollback();
		}

		// Once the lock is gone the same update goes through: nothing was left behind.
		patient.put().uri("/v1/service-accounts/" + id).header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(Map.of("description", "unblocked", "version", 0))
				.exchange().expectStatus().isOk().expectBody().jsonPath("$.description").isEqualTo("unblocked");
	}

	/**
	 * A page of the chain walk is one SELECT, streamed while the walk rehashes
	 * every row: 20,000 rows take several seconds here, past this context's
	 * 2-second statement timeout, and still verify, because the walk runs under its
	 * own bound, its request deadline (15 seconds). Without that bound the request
	 * answers 504 at 2 seconds. On a host slow enough to need more than 80% of the
	 * deadline the walk pages instead, so the test follows the pages.
	 */
	@Test
	void aLongChainWalkIsBoundByItsRequestDeadlineNotThePools() {
		// A checkpoint needs a head: this test may be the first to append.
		store.record("db-timeout-walk", null, "walk.start", "success", null, null, Map.of()).block();
		AuditChainTestSupport.Checkpoint start = AuditChainTestSupport.checkpoint(auditEvents);
		String padding = "p".repeat(256);
		for (int batch = 0; batch < 10; batch++) {
			List<AuditRecord> records = new ArrayList<>();
			for (int i = 0; i < WALK_ROWS / 10; i++) {
				records.add(AuditRecord.builder("db-timeout-walk", null, "walk.probe", "success")
						.detail(Map.of("batch", Integer.toString(batch), "i", Integer.toString(i), "pad", padding))
						.build());
			}
			store.recordAll(records).block();
		}
		long lastSeeded = AuditChainTestSupport.checkpoint(auditEvents).seq();
		String token = tokenWith("svc-db-walk-" + UUID.randomUUID(), PlatformPermissions.AUDIT_READ);
		WebTestClient patient = client.mutate().responseTimeout(Duration.ofSeconds(20)).build();

		long fromSeq = start.seq();
		String recordHash = start.recordHash();
		for (int pages = 1;; pages++) {
			assertThat(pages).as("pages to cover %s rows", WALK_ROWS).isLessThanOrEqualTo(10);
			JsonNode page = JSON.readTree(patient.get()
					.uri("/v1/audit-chain/verification?fromSeq=" + fromSeq + "&recordHash=" + recordHash + "&maxRows="
							+ WALK_ROWS)
					.header("Authorization", "Bearer " + token).exchange().expectStatus().isOk().expectBody()
					.returnResult().getResponseBody());
			assertThat(page.get("valid").asBoolean()).as(page.toString()).isTrue();
			JsonNode head = page.get("head");
			if (head.get("seq").asLong() >= lastSeeded) {
				break;
			}
			fromSeq = head.get("seq").asLong();
			recordHash = head.get("recordHash").asString();
		}
	}

	@Test
	void auditPruneBoundsItsOwnLockWaits() {
		String config = ownerDb()
				.sql("SELECT array_to_string(proconfig, ',') FROM pg_proc"
						+ " WHERE oid = 'runtime.audit_prune_before(timestamptz)'::regprocedure")
				.map(row -> row.get(0, String.class)).one().block();

		assertThat(config).contains("lock_timeout=10s");
	}

	private String show(String setting) {
		return db.sql("SHOW " + setting).map(row -> row.get(0, String.class)).one().block();
	}

	private long runtimeBackendsWaitingOnALock() {
		return ownerDb()
				.sql("SELECT count(*) FROM pg_stat_activity WHERE usename = 'cp_runtime' AND wait_event_type = 'Lock'")
				.map(row -> row.get(0, Long.class)).one().block();
	}

	private String createServiceAccount(String token) {
		return client.post().uri("/v1/service-accounts").header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("name", "sa-" + UUID.randomUUID(), "authMethod", "client_secret")).exchange()
				.expectStatus().isCreated().returnResult(Map.class).getResponseBody().blockFirst().get("id").toString();
	}
}
