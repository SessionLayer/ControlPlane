package io.sessionlayer.controlplane.data;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.audit.AuditChainTestSupport;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import io.sessionlayer.controlplane.data.runtime.RecordingRef;
import io.sessionlayer.controlplane.data.runtime.RecordingRefRepository;
import io.sessionlayer.controlplane.data.runtime.SshSession;
import io.sessionlayer.controlplane.data.runtime.SshSessionRepository;
import java.time.Instant;
import java.time.YearMonth;
import java.time.ZoneOffset;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.test.StepVerifier;

class AuditPartitioningIT extends AbstractDataIT {

	@Autowired
	private AuditEventRepository audits;

	@Autowired
	private RecordingRefRepository recordings;

	@Autowired
	private SshSessionRepository sessions;

	@Autowired
	private DatabaseClient db;

	@Autowired
	private TransactionalOperator tx;

	private static Instant midMonth(int monthsFromNow) {
		return YearMonth.now(ZoneOffset.UTC).plusMonths(monthsFromNow).atDay(15).atStartOfDay(ZoneOffset.UTC)
				.toInstant();
	}

	private static String partitionOf(int monthsFromNow) {
		return "audit_event_" + YearMonth.now(ZoneOffset.UTC).plusMonths(monthsFromNow)
				.format(java.time.format.DateTimeFormatter.ofPattern("yyyyMM"));
	}

	private String partitionForRow(UUID id) {
		return db.sql("SELECT tableoid::regclass::text FROM runtime.audit_event WHERE id = :id").bind("id", id)
				.map(row -> row.get(0, String.class)).one().block();
	}

	private long partitionCount(String name) {
		return db.sql(
				"SELECT count(*) FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid " + "WHERE c.relname = :n")
				.bind("n", name).map(row -> row.get(0, Long.class)).one().block();
	}

	private AuditEvent auditAt(Instant when, String actor) {
		return AuditEvent.create(when, actor, null, "probe", "success", null, null, null, null, null, null, null, null);
	}

	// Chained like every row, with the occurred_at the test needs. Past or now
	// only: a future row would lift every later append's occurred_at in this
	// shared database (AuditRetentionChainIT routes a future row in its own).
	private AuditEvent append(Instant when, String actor) {
		return AuditChainTestSupport.appendChained(db, tx, audits, auditAt(when, actor)).block();
	}

	private void ensure(int monthsFromNow) {
		java.time.LocalDate d = YearMonth.now(ZoneOffset.UTC).plusMonths(monthsFromNow).atDay(1);
		db.sql("SELECT runtime.audit_ensure_partition(:d)").bind("d", d).fetch().one().block();
	}

	@Test
	void rowsRouteToCorrectMonthlyPartitions() {
		ensure(-14);
		ensure(0);
		var past = append(midMonth(-14), "past");
		var now = append(Instant.now(), "now");

		assertThat(partitionForRow(past.id())).isEqualTo("runtime." + partitionOf(-14));
		assertThat(partitionForRow(now.id())).isEqualTo("runtime." + partitionOf(0));

		assertThat(audits.findById(now.id()).block()).isNotNull();
		assertThat(now.version()).isNotNull();
	}

	@Test
	void pruneDropsOldPartitionsAndKeepsInWindow() {
		ensure(-16);
		ensure(0);
		var oldRow = append(midMonth(-16), "old");
		var keepRow = append(Instant.now(), "keep");
		assertThat(partitionCount(partitionOf(-16))).isEqualTo(1);

		// Outside the default 365-day retention window, which the prune enforces.
		Instant cutoff = YearMonth.now(ZoneOffset.UTC).minusMonths(15).atDay(1).atStartOfDay(ZoneOffset.UTC)
				.toInstant();
		List<String> dropped = ownerClient().sql("SELECT unnest(runtime.audit_prune_before(:c)) AS name")
				.bind("c", cutoff).map(row -> row.get("name", String.class)).all().collectList().block();

		assertThat(dropped).contains(partitionOf(-16));
		assertThat(partitionCount(partitionOf(-16))).isZero();
		assertThat(audits.findById(oldRow.id()).block()).isNull();
		assertThat(audits.findById(keepRow.id()).block()).isNotNull();
		// The prune recorded itself in the chain, naming what it dropped.
		AuditEvent prune = audits.findNewestByAction("audit.prune").block();
		assertThat(prune.detail().get("dropped").asString()).contains(partitionOf(-16));
		assertThat(prune.actor()).isEqualTo("db:" + POSTGRES.getUsername());

		var fresh = append(Instant.now(), "fresh");
		assertThat(fresh).isNotNull();
		StepVerifier.create(db.sql("UPDATE runtime.audit_event SET actor = 'x' WHERE id = :id").bind("id", fresh.id())
				.fetch().rowsUpdated()).verifyError();
	}

	/**
	 * W-85: the prune never reaches inside the configured audit retention window,
	 * whatever cutoff the caller passes.
	 */
	@Test
	void aPruneInsideTheRetentionWindowIsRefused() {
		ensure(-2);
		Instant cutoff = YearMonth.now(ZoneOffset.UTC).minusMonths(1).atDay(1).atStartOfDay(ZoneOffset.UTC).toInstant();

		StepVerifier
				.create(ownerClient().sql("SELECT runtime.audit_prune_before(:c)").bind("c", cutoff).fetch()
						.rowsUpdated())
				.verifyErrorMatches(e -> NestedExceptionUtils.getMostSpecificCause(e).getMessage()
						.contains("audit retention window"));
		assertThat(partitionCount(partitionOf(-2))).isEqualTo(1);
	}

	@Test
	void legalHoldAndComplianceRecordingsAreNotPrunable() {
		var expired = Instant.now().minusSeconds(3600);
		var s1 = sessions.save(session()).block();
		var s2 = sessions.save(session()).block();
		var s3 = sessions.save(session()).block();

		recordings.save(recording(s1.id(), "k-prunable", expired, false, "governance")).block();
		recordings.save(recording(s2.id(), "k-legalhold", expired, true, "governance")).block();
		recordings.save(recording(s3.id(), "k-compliance", expired, false, "compliance")).block();

		List<String> prunable = db.sql("SELECT object_key FROM runtime.recording_prunable(now())")
				.map(row -> row.get(0, String.class)).all().collectList().block();

		assertThat(prunable).contains("k-prunable");
		assertThat(prunable).doesNotContain("k-legalhold", "k-compliance");
	}

	private SshSession session() {
		return SshSession.create("u", null, null, "deploy", null, null, "standing", List.of("shell"), null, null, null,
				null, 1L, null, Instant.now());
	}

	private RecordingRef recording(UUID sessionId, String objectKey, Instant retentionUntil, boolean legalHold,
			String wormMode) {
		return new RecordingRef(io.sessionlayer.controlplane.data.Uuids.v7(), sessionId, objectKey, "kms://ref", null,
				wormMode, null, retentionUntil, legalHold, "finalized", "asciicast-v2", null, null, null, null, null,
				null, null, RecordingRef.CONTAINER_SLREC2, null, null, null);
	}
}
