package io.sessionlayer.controlplane.audit;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.audit.AuditChainVerifier.Anchor;
import io.sessionlayer.controlplane.audit.AuditChainVerifier.Reason;
import io.sessionlayer.controlplane.audit.AuditChainVerifier.Result;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * W-85: the walk recomputes every row's hash from its content, never skips a
 * row, refuses an occurred_at that runs backwards, checks where it starts (the
 * genesis row, the newest prune's boundary, or a checkpoint), and stops at the
 * first break, naming the row.
 */
class AuditChainVerifierTest {

	private static final JsonMapper JSON = JsonMapper.builder().build();

	private final List<AuditEvent> chain = chain(10);

	@Test
	void theWholeChainVerifiesFromGenesis() {
		Result result = AuditChainVerifier.verifyFromOldest(chain, null);

		assertThat(result.valid()).isTrue();
		assertThat(result.anchor()).isEqualTo(Anchor.GENESIS);
		assertThat(result.rows()).isEqualTo(10);
		assertThat(result.first()).isEqualTo(chain.getFirst());
		assertThat(result.head()).isEqualTo(chain.getLast());
	}

	/** Rows removed from the start with no prune recorded: not retention. */
	@Test
	void anUnrecordedMissingPrefixIsAPruneBoundaryMismatch() {
		Result result = AuditChainVerifier.verifyFromOldest(chain.subList(4, 10), null);

		assertThat(result.reason()).isEqualTo(Reason.PRUNE_BOUNDARY_MISMATCH);
		assertThat(result.reason().wireName()).isEqualTo("prune_boundary_mismatch");
		assertThat(result.failedAt()).isEqualTo(chain.get(4));
		assertThat(result.rows()).isZero();
	}

	/** What a retention prune leaves: its record names the oldest row left. */
	@Test
	void aRetainedSuffixVerifiesFromTheNewestPrunesBoundary() {
		List<AuditEvent> retained = withPrune(chain.subList(4, 10), boundaryOf(chain.get(4)));

		Result result = AuditChainVerifier.verifyFromOldest(retained, retained.getLast());

		assertThat(result.valid()).as(result.failure()).isTrue();
		assertThat(result.anchor()).isEqualTo(Anchor.PRUNE_BOUNDARY);
		assertThat(result.rows()).isEqualTo(7);
		assertThat(result.first()).isEqualTo(chain.get(4));
	}

	/** More dropped than the prune recorded: the oldest row is not its boundary. */
	@Test
	void aDeeperCutThanThePruneRecordedIsAPruneBoundaryMismatch() {
		List<AuditEvent> retained = withPrune(chain.subList(4, 10), boundaryOf(chain.get(4)));
		List<AuditEvent> deeper = retained.subList(2, retained.size());

		Result result = AuditChainVerifier.verifyFromOldest(deeper, retained.getLast());

		assertThat(result.reason()).isEqualTo(Reason.PRUNE_BOUNDARY_MISMATCH);
		assertThat(result.failedAt()).isEqualTo(chain.get(6));
	}

	@Test
	void aPruneThatLeftNoOlderRowMustBeTheOldestRow() {
		List<AuditEvent> retained = withPrune(List.of(chain.getLast()), boundaryOf(null));
		AuditEvent prune = retained.getLast();

		assertThat(AuditChainVerifier.verifyFromOldest(List.of(prune), prune).valid()).isTrue();
		assertThat(AuditChainVerifier.verifyFromOldest(retained, prune).reason())
				.isEqualTo(Reason.PRUNE_BOUNDARY_MISMATCH);
	}

	@Test
	void aMutatedRowIsNamedAndTheWalkStopsThere() {
		List<AuditEvent> tampered = new ArrayList<>(chain);
		AuditEvent v = tampered.get(6);
		tampered.set(6, rebuilt(v, "mallory", v.occurredAt(), v.prevHash(), v.recordHash(), v.seq()));

		Result result = AuditChainVerifier.verifyFromOldest(tampered, null);

		assertThat(result.valid()).isFalse();
		assertThat(result.reason()).isEqualTo(Reason.RECORD_HASH_MISMATCH);
		assertThat(result.reason().wireName()).isEqualTo("record_hash_mismatch");
		assertThat(result.failedAt()).isSameAs(tampered.get(6));
		assertThat(result.failure()).contains(v.id().toString()).contains("seq " + v.seq());
		assertThat(result.rows()).isEqualTo(6);
		assertThat(result.head()).isEqualTo(chain.get(5));
	}

	@Test
	void aRemovedMiddleRowBreaksTheLink() {
		List<AuditEvent> excised = new ArrayList<>(chain);
		excised.remove(6);

		Result result = AuditChainVerifier.verifyFromOldest(excised, null);

		assertThat(result.reason()).isEqualTo(Reason.PREV_HASH_MISMATCH);
		assertThat(result.failedAt()).isEqualTo(chain.get(7));
		assertThat(result.rows()).isEqualTo(6);
	}

	/** Every row is walked: a hashless row is reported, never skipped. */
	@Test
	void aRowWithoutAHashIsAFailureNotASkip() {
		List<AuditEvent> withHashless = new ArrayList<>(chain);
		AuditEvent v = chain.get(5);
		withHashless.add(6, rebuilt(v, "inserted", v.occurredAt(), null, null, v.seq() + 1));

		Result result = AuditChainVerifier.verifyFromOldest(withHashless, null);

		assertThat(result.reason()).isEqualTo(Reason.UNCHAINED_ROW);
		assertThat(result.failedAt()).isSameAs(withHashless.get(6));
		assertThat(result.rows()).isEqualTo(6);
	}

	/**
	 * A row appended with a correct link and hash but an earlier occurred_at: what
	 * a holder of the runtime credential could write, and the Control Plane never
	 * does.
	 */
	@Test
	void aBackdatedButCorrectlyChainedRowIsRefused() {
		List<AuditEvent> appended = new ArrayList<>(chain);
		AuditEvent backdated = AuditEvent.create(chain.getFirst().occurredAt().minus(1, ChronoUnit.DAYS),
				"backdated", null, "policy.update", "success", null, null, null, null, null, null, null, null);
		String prev = chain.getLast().recordHash();
		AuditEvent linked = backdated.withChain(prev, AuditRecordHash.recordHash(prev, backdated));
		appended.add(rebuilt(linked, linked.actor(), linked.occurredAt(), linked.prevHash(), linked.recordHash(),
				chain.getLast().seq() + 1));

		Result result = AuditChainVerifier.verifyFromOldest(appended, null);

		assertThat(result.reason()).isEqualTo(Reason.OCCURRED_AT_DECREASING);
		assertThat(result.failedAt()).isSameAs(appended.getLast());
		assertThat(result.rows()).isEqualTo(10);
	}

	@Test
	void aRowRewrittenWithAConsistentHashStillBreaksTheNextLink() {
		List<AuditEvent> rewritten = new ArrayList<>(chain);
		AuditEvent v = rewritten.get(3);
		AuditEvent forged = rebuilt(v, "mallory", v.occurredAt(), null, null, v.seq());
		rewritten.set(3, forged.withChain(v.prevHash(), AuditRecordHash.recordHash(v.prevHash(), forged)));

		Result result = AuditChainVerifier.verifyFromOldest(rewritten, null);

		assertThat(result.reason()).isEqualTo(Reason.PREV_HASH_MISMATCH);
		assertThat(result.failedAt()).isEqualTo(chain.get(4));
	}

	@Test
	void reorderedRowsBreakTheLink() {
		List<AuditEvent> reordered = new ArrayList<>(chain);
		reordered.set(5, chain.get(6));
		reordered.set(6, chain.get(5));

		Result result = AuditChainVerifier.verifyFromOldest(reordered, null);

		assertThat(result.reason()).isEqualTo(Reason.PREV_HASH_MISMATCH);
		assertThat(result.failedAt()).isEqualTo(chain.get(6));
	}

	@Test
	void aRepeatedSeqIsRefused() {
		List<AuditEvent> repeated = new ArrayList<>(chain);
		AuditEvent v = chain.get(6);
		repeated.set(6, rebuilt(v, v.actor(), v.occurredAt(), v.prevHash(), v.recordHash(), chain.get(5).seq()));

		assertThat(AuditChainVerifier.verifyFromOldest(repeated, null).reason())
				.isEqualTo(Reason.SEQ_NOT_INCREASING);
	}

	@Test
	void aCheckpointAnchorsTheFirstRow() {
		AuditEvent checkpoint = chain.get(3);

		Result result = walk(checkpoint.seq(), checkpoint.recordHash(), chain.subList(3, 10));

		assertThat(result.valid()).as(result.failure()).isTrue();
		assertThat(result.anchor()).isEqualTo(Anchor.CHECKPOINT);
		assertThat(result.rows()).isEqualTo(7);
		assertThat(result.head()).isEqualTo(chain.getLast());
	}

	/**
	 * A party able to rewrite the chain from a row on recomputes every hash after
	 * it, so the rewritten rows verify among themselves; only a hash recorded
	 * earlier, off the platform, shows it.
	 */
	@Test
	void aChainRewrittenFromTheCheckpointOnFailsTheCheckpoint() {
		AuditEvent checkpoint = chain.get(3);
		List<AuditEvent> rewritten = new ArrayList<>();
		String prev = checkpoint.prevHash();
		for (AuditEvent v : chain.subList(3, 10)) {
			AuditEvent forged = rebuilt(v, "mallory", v.occurredAt(), null, null, v.seq());
			AuditEvent linked = forged.withChain(prev, AuditRecordHash.recordHash(prev, forged));
			rewritten.add(linked);
			prev = linked.recordHash();
		}
		assertThat(AuditChainVerifier.verify(rewritten).valid()).as("self-consistent").isTrue();

		Result anchored = walk(checkpoint.seq(), checkpoint.recordHash(), rewritten);

		assertThat(anchored.reason()).isEqualTo(Reason.CHECKPOINT_MISMATCH);
		assertThat(anchored.rows()).isZero();
	}

	@Test
	void aCheckpointWhoseRowIsGoneIsNotFound() {
		AuditEvent checkpoint = chain.get(3);

		Result skipped = walk(checkpoint.seq(), checkpoint.recordHash(), chain.subList(4, 10));
		Result empty = walk(checkpoint.seq(), checkpoint.recordHash(), List.of());

		assertThat(skipped.reason()).isEqualTo(Reason.CHECKPOINT_NOT_FOUND);
		assertThat(skipped.failedAt()).isNull();
		assertThat(empty.reason()).isEqualTo(Reason.CHECKPOINT_NOT_FOUND);
	}

	@Test
	void anUnanchoredWalkTakesTheFirstPrevHashAsGiven() {
		Result result = AuditChainVerifier.verify(chain.subList(4, 10));

		assertThat(result.valid()).isTrue();
		assertThat(result.anchor()).isEqualTo(Anchor.NONE);
	}

	@Test
	void anEmptyChainIsValidWhenNothingWasPruned() {
		Result result = AuditChainVerifier.verifyFromOldest(List.of(), null);

		assertThat(result.valid()).isTrue();
		assertThat(result.rows()).isZero();
		assertThat(result.first()).isNull();
		assertThat(result.head()).isNull();
	}

	@Test
	void aStoppedWalkAcceptsNothingMore() {
		List<AuditEvent> excised = new ArrayList<>(chain);
		excised.remove(2);
		AuditChainVerifier.Walk walk = AuditChainVerifier.fromOldest(null);

		List<Boolean> accepted = excised.stream().map(walk::accept).toList();

		assertThat(accepted).containsExactly(true, true, false, false, false, false, false, false, false);
		assertThat(walk.result().failedAt()).isEqualTo(chain.get(3));
	}

	private static Result walk(long checkpointSeq, String checkpointHash, List<AuditEvent> rows) {
		AuditChainVerifier.Walk walk = new AuditChainVerifier.Walk(checkpointSeq, checkpointHash);
		for (AuditEvent row : rows) {
			if (!walk.accept(row)) {
				break;
			}
		}
		return walk.result();
	}

	private static ObjectNode boundaryOf(AuditEvent oldest) {
		return JSON.createObjectNode().put("cutoff", "2025-01-01T00:00:00Z").put("retention_days", "365")
				.put("dropped", "audit_event_202412")
				.put("boundary_seq", oldest == null ? "" : oldest.seq().toString())
				.put("boundary_prev_hash", oldest == null ? "" : oldest.prevHash())
				.put("boundary_record_hash", oldest == null ? "" : oldest.recordHash());
	}

	/** {@code rows} followed by a chained audit.prune row with this detail. */
	private static List<AuditEvent> withPrune(List<AuditEvent> rows, ObjectNode detail) {
		AuditEvent last = rows.getLast();
		AuditEvent prune = AuditEvent.create(last.occurredAt().plusMillis(1), "db:owner", null,
				AuditChainVerifier.PRUNE_ACTION, "success", null, null, null, null, null, null, null, detail);
		AuditEvent linked = prune.withChain(last.recordHash(), AuditRecordHash.recordHash(last.recordHash(), prune));
		List<AuditEvent> out = new ArrayList<>(rows);
		out.add(rebuilt(linked, linked.actor(), linked.occurredAt(), linked.prevHash(), linked.recordHash(),
				last.seq() + 1));
		return out;
	}

	private static AuditEvent rebuilt(AuditEvent v, String actor, Instant occurredAt, String prevHash,
			String recordHash, Long seq) {
		return new AuditEvent(v.id(), occurredAt, actor, v.subject(), v.action(), v.outcome(), v.correlationId(),
				v.sessionId(), v.nodeId(), v.nodeLabels(), v.sourceIp(), v.accessModel(), v.capabilities(), v.detail(),
				prevHash, recordHash, v.version(), v.createdAt(), seq);
	}

	/** Chained rows with the seq values Postgres would give them. */
	private static List<AuditEvent> chain(int count) {
		Instant at = Instant.now().truncatedTo(ChronoUnit.MICROS);
		List<AuditEvent> unchained = IntStream.range(0, count)
				.mapToObj(i -> AuditEvent.create(at.plusMillis(i), "alice@corp", "node-" + i, "chain.probe", "success",
						null, UUID.randomUUID(), null, null, null, null, null,
						JSON.createObjectNode().put("i", Integer.toString(i))))
				.toList();
		List<AuditEvent> chained = AuditRecordHash.chain(AuditRecordHash.GENESIS, unchained);
		List<AuditEvent> withSeq = new ArrayList<>(count);
		for (int i = 0; i < count; i++) {
			AuditEvent e = chained.get(i);
			withSeq.add(rebuilt(e, e.actor(), e.occurredAt(), e.prevHash(), e.recordHash(), 100L + 3 * i));
		}
		return withSeq;
	}
}
