package io.sessionlayer.controlplane.data;

import static org.assertj.core.api.Assertions.assertThat;

import io.r2dbc.spi.ConnectionFactories;
import io.r2dbc.spi.ConnectionFactoryOptions;
import io.sessionlayer.controlplane.audit.AuditChainTestSupport;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.transaction.reactive.TransactionalOperator;
import org.testcontainers.postgresql.PostgreSQLContainer;
import reactor.test.StepVerifier;
import tools.jackson.databind.ObjectMapper;

class AppendOnlyAuditIT extends AbstractDataIT {

	@Autowired
	private AuditEventRepository auditEvents;

	@Autowired
	private DatabaseClient db;

	@Autowired
	private TransactionalOperator tx;

	@Autowired
	private ObjectMapper objectMapper;

	private static DatabaseClient ownerDb() {
		var options = ConnectionFactoryOptions.builder().option(ConnectionFactoryOptions.DRIVER, "postgresql")
				.option(ConnectionFactoryOptions.HOST, POSTGRES.getHost())
				.option(ConnectionFactoryOptions.PORT, POSTGRES.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT))
				.option(ConnectionFactoryOptions.DATABASE, POSTGRES.getDatabaseName())
				.option(ConnectionFactoryOptions.USER, POSTGRES.getUsername())
				.option(ConnectionFactoryOptions.PASSWORD, POSTGRES.getPassword()).build();
		return DatabaseClient.create(ConnectionFactories.get(options));
	}

	private AuditEvent sampleEvent(UUID correlationId) {
		return AuditEvent.create(Instant.now(), "admin@corp", "alice@corp", "jit.approve", "success", correlationId,
				null, null, objectMapper.readTree("{\"env\":\"prod\"}"), "203.0.113.7", "jit", List.of("shell", "exec"),
				objectMapper.readTree("{\"rule\":\"r1\"}"));
	}

	private AuditEvent appendChained(AuditEvent event) {
		return AuditChainTestSupport.appendChained(db, tx, auditEvents, event).block();
	}

	@Test
	void insertIsAllowed() {
		var saved = appendChained(sampleEvent(UUID.randomUUID()));
		assertThat(saved).isNotNull();
		assertThat(auditEvents.findById(saved.id()).block()).isNotNull();
	}

	/**
	 * W-85: a row without a hash is not one the verifier could skip; the schema
	 * refuses it, so search can never show a row that verification does not see.
	 */
	@Test
	void aRowWithoutAHashIsRefused() {
		StepVerifier.create(auditEvents.save(sampleEvent(UUID.randomUUID())))
				.verifyError(DataIntegrityViolationException.class);
		AuditEvent prevOnly = sampleEvent(UUID.randomUUID()).withChain("0".repeat(64), null);
		StepVerifier.create(auditEvents.save(prevOnly)).verifyError(DataIntegrityViolationException.class);
	}

	@Test
	void aHashOfTheWrongShapeIsRefused() {
		AuditEvent upper = sampleEvent(UUID.randomUUID()).withChain("0".repeat(64), "A".repeat(64));
		AuditEvent shortHash = sampleEvent(UUID.randomUUID()).withChain("abc", "0".repeat(64));
		StepVerifier.create(auditEvents.save(upper)).verifyError(DataIntegrityViolationException.class);
		StepVerifier.create(auditEvents.save(shortHash)).verifyError(DataIntegrityViolationException.class);
	}

	@Test
	void updateIsRejectedByTrigger() {
		var saved = appendChained(sampleEvent(UUID.randomUUID()));
		StepVerifier
				.create(ownerDb().sql("UPDATE runtime.audit_event SET actor = 'TAMPERED' WHERE id = :id")
						.bind("id", saved.id()).fetch().rowsUpdated())
				.verifyError(DataIntegrityViolationException.class);
	}

	@Test
	void malformedSourceIpRejected() {
		var bad = AuditEvent.create(Instant.now(), "admin@corp", null, "login", "success", null, null, null, null,
				"not-an-ip", null, null, null);
		StepVerifier.create(AuditChainTestSupport.appendChained(db, tx, auditEvents, bad))
				.verifyError(DataIntegrityViolationException.class);
	}

	@Test
	void deleteIsRejectedByTrigger() {
		var saved = appendChained(sampleEvent(UUID.randomUUID()));
		StepVerifier.create(ownerDb().sql("DELETE FROM runtime.audit_event WHERE id = :id").bind("id", saved.id())
				.fetch().rowsUpdated()).verifyError(DataIntegrityViolationException.class);
	}

	@Test
	void truncateIsRejectedByTrigger() {
		StepVerifier.create(ownerDb().sql("TRUNCATE runtime.audit_event").fetch().rowsUpdated())
				.verifyError(DataIntegrityViolationException.class);
	}

	@Test
	void oneCorrelatedStreamAcrossTrails() {
		UUID correlation = UUID.randomUUID();
		appendChained(sampleEvent(correlation));
		appendChained(AuditEvent.create(Instant.now(), "alice@corp", "node-1", "ssh.connect", "success", correlation,
				UUID.randomUUID(), UUID.randomUUID(), null, "203.0.113.7", "jit", List.of("shell"), null));
		assertThat(auditEvents.findByCorrelationId(correlation).collectList().block()).hasSize(2);
	}

	@Test
	void secretBearingTablesStoreHashesOrReferencesOnly() {
		var joinTokenCols = columnsOf("runtime", "join_token");
		assertThat(joinTokenCols).contains("token_hash").doesNotContain("token", "secret", "raw_token");

		var otpCols = columnsOf("runtime", "otp");
		assertThat(otpCols).contains("otp_hash").doesNotContain("secret", "raw_otp");

		assertThat(columnsOf("config", "ca_config")).contains("key_reference").doesNotContain("private_key",
				"key_material", "key_pem");
		assertThat(columnsOf("runtime", "recording_ref")).contains("encryption_key_ref")
				.doesNotContain("encryption_key", "key_material");
	}

	private List<String> columnsOf(String schema, String table) {
		return db
				.sql("SELECT column_name FROM information_schema.columns "
						+ "WHERE table_schema = :s AND table_name = :t")
				.bind("s", schema).bind("t", table).map(row -> row.get("column_name", String.class)).all().collectList()
				.block();
	}
}
