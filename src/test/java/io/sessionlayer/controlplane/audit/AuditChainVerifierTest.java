package io.sessionlayer.controlplane.audit;

import static org.assertj.core.api.Assertions.assertThat;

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

/**
 * W-85: the walk recomputes every row's hash from its content, starts at the
 * oldest row it is given (retention drops a prefix), or at a checkpoint, and
 * stops at the first break, naming the row.
 */
class AuditChainVerifierTest {

	private static final JsonMapper JSON = JsonMapper.builder().build();

	private final List<AuditEvent> chain = chain(10);

	@Test
	void theWholeChainVerifiesFromGenesis() {
		Result result = AuditChainVerifier.verify(chain);

		assertThat(result.valid()).isTrue();
		assertThat(result.startsAtGenesis()).isTrue();
		assertThat(result.rows()).isEqualTo(10);
		assertThat(result.first()).isEqualTo(chain.getFirst());
		assertThat(result.head()).isEqualTo(chain.getLast());
	}

	/** What a retention prune leaves: the oldest rows are gone, the rest verify. */
	@Test
	void aRetainedSuffixVerifiesFromItsFirstRow() {
		Result result = AuditChainVerifier.verify(chain.subList(4, 10));

		assertThat(result.valid()).as(result.failure()).isTrue();
		assertThat(result.startsAtGenesis()).isFalse();
		assertThat(result.rows()).isEqualTo(6);
		assertThat(result.first()).isEqualTo(chain.get(4));
	}

	@Test
	void aMutatedRowIsNamedAndTheWalkStopsThere() {
		List<AuditEvent> tampered = new ArrayList<>(chain.subList(4, 10));
		AuditEvent v = tampered.get(2);
		tampered.set(2, new AuditEvent(v.id(), v.occurredAt(), "mallory", v.subject(), v.action(), v.outcome(),
				v.correlationId(), v.sessionId(), v.nodeId(), v.nodeLabels(), v.sourceIp(), v.accessModel(),
				v.capabilities(), v.detail(), v.prevHash(), v.recordHash(), v.version(), v.createdAt(), v.seq()));

		Result result = AuditChainVerifier.verify(tampered);

		assertThat(result.valid()).isFalse();
		assertThat(result.reason()).isEqualTo(Reason.RECORD_HASH_MISMATCH);
		assertThat(result.reason().wireName()).isEqualTo("record_hash_mismatch");
		assertThat(result.failedAt()).isSameAs(tampered.get(2));
		assertThat(result.failure()).contains(v.id().toString()).contains("seq " + v.seq());
		assertThat(result.rows()).isEqualTo(2);
		assertThat(result.head()).isEqualTo(chain.get(5));
	}

	@Test
	void aRemovedMiddleRowBreaksTheLink() {
		List<AuditEvent> excised = new ArrayList<>(chain);
		excised.remove(6);

		Result result = AuditChainVerifier.verify(excised);

		assertThat(result.reason()).isEqualTo(Reason.PREV_HASH_MISMATCH);
		assertThat(result.failedAt()).isEqualTo(chain.get(7));
		assertThat(result.rows()).isEqualTo(6);
	}

	@Test
	void aRowRewrittenWithAConsistentHashStillBreaksTheNextLink() {
		List<AuditEvent> rewritten = new ArrayList<>(chain);
		AuditEvent v = rewritten.get(3);
		AuditEvent forged = new AuditEvent(v.id(), v.occurredAt(), "mallory", v.subject(), v.action(), v.outcome(),
				v.correlationId(), v.sessionId(), v.nodeId(), v.nodeLabels(), v.sourceIp(), v.accessModel(),
				v.capabilities(), v.detail(), null, null, v.version(), v.createdAt(), v.seq());
		rewritten.set(3, forged.withChain(v.prevHash(), AuditRecordHash.recordHash(v.prevHash(), forged)));

		Result result = AuditChainVerifier.verify(rewritten);

		assertThat(result.reason()).isEqualTo(Reason.PREV_HASH_MISMATCH);
		assertThat(result.failedAt()).isEqualTo(chain.get(4));
	}

	@Test
	void reorderedRowsBreakTheLink() {
		List<AuditEvent> reordered = new ArrayList<>(chain);
		reordered.set(5, chain.get(6));
		reordered.set(6, chain.get(5));

		Result result = AuditChainVerifier.verify(reordered);

		assertThat(result.reason()).isEqualTo(Reason.PREV_HASH_MISMATCH);
		assertThat(result.failedAt()).isEqualTo(chain.get(6));
	}

	@Test
	void aRepeatedSeqIsRefused() {
		List<AuditEvent> repeated = new ArrayList<>(chain);
		AuditEvent v = chain.get(6);
		repeated.set(6,
				new AuditEvent(v.id(), v.occurredAt(), v.actor(), v.subject(), v.action(), v.outcome(),
						v.correlationId(), v.sessionId(), v.nodeId(), v.nodeLabels(), v.sourceIp(), v.accessModel(),
						v.capabilities(), v.detail(), v.prevHash(), v.recordHash(), v.version(), v.createdAt(),
						chain.get(5).seq()));

		assertThat(AuditChainVerifier.verify(repeated).reason()).isEqualTo(Reason.SEQ_NOT_INCREASING);
	}

	@Test
	void aCheckpointAnchorsTheFirstRow() {
		AuditEvent checkpoint = chain.get(3);

		Result result = walk(checkpoint.seq(), checkpoint.recordHash(), chain.subList(3, 10));

		assertThat(result.valid()).as(result.failure()).isTrue();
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
			AuditEvent forged = new AuditEvent(v.id(), v.occurredAt(), "mallory", v.subject(), v.action(), v.outcome(),
					v.correlationId(), v.sessionId(), v.nodeId(), v.nodeLabels(), v.sourceIp(), v.accessModel(),
					v.capabilities(), v.detail(), null, null, v.version(), v.createdAt(), v.seq());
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
	void anEmptyWalkIsValidAndPlacesNothing() {
		Result result = AuditChainVerifier.verify(List.of());

		assertThat(result.valid()).isTrue();
		assertThat(result.rows()).isZero();
		assertThat(result.first()).isNull();
		assertThat(result.head()).isNull();
		assertThat(result.startsAtGenesis()).isFalse();
	}

	@Test
	void aStoppedWalkAcceptsNothingMore() {
		List<AuditEvent> excised = new ArrayList<>(chain);
		excised.remove(2);
		AuditChainVerifier.Walk walk = new AuditChainVerifier.Walk();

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
			withSeq.add(new AuditEvent(e.id(), e.occurredAt(), e.actor(), e.subject(), e.action(), e.outcome(),
					e.correlationId(), e.sessionId(), e.nodeId(), e.nodeLabels(), e.sourceIp(), e.accessModel(),
					e.capabilities(), e.detail(), e.prevHash(), e.recordHash(), e.version(), e.createdAt(),
					100L + 3 * i));
		}
		return withSeq;
	}
}
