package io.sessionlayer.controlplane.audit;

import static org.assertj.core.api.Assertions.assertThat;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.sessionlayer.controlplane.audit.AuditChainVerifier.Reason;
import io.sessionlayer.controlplane.audit.AuditEventStore.ChainPage;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import io.sessionlayer.controlplane.support.AbstractAuthIT;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.transaction.reactive.TransactionalOperator;
import tools.jackson.databind.ObjectMapper;

/**
 * A chain verification page that runs out of time stops where it has got to,
 * answers {@code complete: false}, and the next page resumes from its head with
 * the right verdict. The store here has no page budget at all, so every page
 * stops at the two rows it always verifies: deterministic, where a real budget
 * would depend on the host's speed.
 */
class AuditChainPagingIT extends AbstractAuthIT {

	/** Far more pages than any of these walks needs. */
	private static final int MAX_PAGES = 200;

	@Autowired
	private AuditEventStore store;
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

	private PostgresAuditEventStore outOfTime() {
		return new PostgresAuditEventStore(events, objectMapper, db, tx, forwarder, identities,
				new SimpleMeterRegistry(), Clock.systemUTC(), Duration.ofSeconds(15), Duration.ZERO);
	}

	/**
	 * Appends {@code count} rows after a fresh head; returns the head, then them.
	 */
	private List<AuditEvent> appendAfterCheckpoint(String actor, int count) {
		store.record(actor, null, "paging.start", "success", null, null, Map.of()).block();
		AuditChainTestSupport.Checkpoint start = AuditChainTestSupport.checkpoint(events);
		for (int i = 0; i < count; i++) {
			store.record(actor, null, "paging.probe", "success", null, null, Map.of("i", Integer.toString(i))).block();
		}
		return AuditChainTestSupport.chainSince(events, start);
	}

	/** Every page from {@code first} to the head, each from the previous one's. */
	private List<ChainPage> walkInPages(PostgresAuditEventStore pages, AuditEvent first) {
		List<ChainPage> walked = new ArrayList<>();
		long fromSeq = first.seq();
		String recordHash = first.recordHash();
		while (walked.size() < MAX_PAGES) {
			ChainPage page = pages.verifyChain(fromSeq, recordHash, AuditChainVerificationService.MAX_ROWS).block();
			walked.add(page);
			if (page.complete() || !page.result().valid()) {
				return walked;
			}
			fromSeq = page.result().head().seq();
			recordHash = page.result().head().recordHash();
		}
		throw new AssertionError("no verdict after " + MAX_PAGES + " pages");
	}

	@Test
	void aPageOutOfTimeStopsAndTheNextResumesFromItsHead() {
		List<AuditEvent> chain = appendAfterCheckpoint("paging-intact", 6);

		List<ChainPage> pages = walkInPages(outOfTime(), chain.get(0));

		ChainPage first = pages.get(0);
		assertThat(first.complete()).as("stopped early").isFalse();
		assertThat(first.result().valid()).isTrue();
		assertThat(first.result().rows()).isEqualTo(PostgresAuditEventStore.MIN_PAGE_ROWS);
		assertThat(first.result().head().seq()).isEqualTo(chain.get(1).seq());
		// Each page starts at the one before's head and gets one row further.
		for (int i = 1; i < pages.size(); i++) {
			AuditChainVerifier.Result result = pages.get(i).result();
			assertThat(result.valid()).as("page %s", i).isTrue();
			assertThat(result.first().seq()).isEqualTo(pages.get(i - 1).result().head().seq());
			assertThat(result.head().seq()).isGreaterThan(result.first().seq());
		}
		ChainPage last = pages.get(pages.size() - 1);
		assertThat(last.complete()).as("the pages reach the head").isTrue();
		assertThat(last.result().head().seq()).isGreaterThanOrEqualTo(chain.get(chain.size() - 1).seq());
	}

	@Test
	void aBreakBeyondTheFirstPageIsFoundByThePageThatReachesIt() {
		List<AuditEvent> chain = appendAfterCheckpoint("paging-tampered", 6);
		AuditEvent victim = chain.get(5);
		tamper(victim, "failure");
		try {
			List<ChainPage> pages = walkInPages(outOfTime(), chain.get(0));

			assertThat(pages).hasSizeGreaterThan(1);
			assertThat(pages.subList(0, pages.size() - 1)).allSatisfy(page -> {
				assertThat(page.result().valid()).isTrue();
				assertThat(page.complete()).isFalse();
			});
			ChainPage broken = pages.get(pages.size() - 1);
			assertThat(broken.result().valid()).isFalse();
			assertThat(broken.complete()).isFalse();
			assertThat(broken.result().reason()).isEqualTo(Reason.RECORD_HASH_MISMATCH);
			assertThat(broken.result().failedAt().id()).isEqualTo(victim.id());
		} finally {
			tamper(victim, victim.outcome());
		}
		// Restored, the same walk verifies through.
		List<ChainPage> again = walkInPages(outOfTime(), chain.get(0));
		assertThat(again.get(again.size() - 1).complete()).isTrue();
		assertThat(again).allSatisfy(page -> assertThat(page.result().valid()).isTrue());
	}

	@Test
	void theNewestPruneIsReadThroughItsPartialIndex() throws Exception {
		// The literal in the query is the action the walk anchors on.
		assertThat(AuditEventRepository.class.getMethod("findNewestPrune").getAnnotation(Query.class).value())
				.contains("action = '" + AuditChainVerifier.PRUNE_ACTION + "'");

		// Every audit partition carries it, the monthly ones created after the
		// migration included.
		long partitions = ownerDb()
				.sql("SELECT count(*) FROM pg_inherits WHERE inhparent = 'runtime.audit_event'::regclass")
				.map(row -> row.get(0, Long.class)).one().block();
		List<String> pruneIndexes = ownerDb().sql("""
				SELECT c.relname FROM pg_inherits inh
				  JOIN pg_index i ON i.indrelid = inh.inhrelid
				  JOIN pg_class c ON c.oid = i.indexrelid
				 WHERE inh.inhparent = 'runtime.audit_event'::regclass
				   AND pg_get_expr(i.indpred, i.indrelid) LIKE '%action = ''audit.prune''%'""")
				.map(row -> row.get(0, String.class)).all().collectList().block();
		assertThat(pruneIndexes).hasSize((int) partitions).isNotEmpty();

		// With sequential scans priced out, the planner reads the partial index,
		// not a backward scan of the whole chain filtered on action.
		String plan = String.join("\n",
				ownerDb()
						.sql("SET enable_seqscan = off; EXPLAIN SELECT * FROM runtime.audit_event"
								+ " WHERE action = 'audit.prune' ORDER BY seq DESC LIMIT 1")
						.map(row -> row.get(0, String.class)).all().collectList().block());
		assertThat(plan).doesNotContain("Seq Scan");
		assertThat(pruneIndexes).anySatisfy(index -> assertThat(plan).contains(index));
	}

	private static void tamper(AuditEvent row, String outcome) {
		ownerDb().sql("BEGIN; SET LOCAL session_replication_role = replica; UPDATE runtime.audit_event SET outcome = '"
				+ outcome + "' WHERE id = '" + row.id() + "'; COMMIT;").then().block();
	}
}
