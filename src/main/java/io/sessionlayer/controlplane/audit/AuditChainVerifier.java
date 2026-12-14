package io.sessionlayer.controlplane.audit;

import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import tools.jackson.databind.JsonNode;

/**
 * Verifies the audit_event hash chain: record_hash = SHA-256(prev_hash ||
 * canonical(event)), recomputed per row in seq order. No row is skipped: a row
 * without a hash fails, and so does one whose occurred_at is earlier than its
 * predecessor's, which the Control Plane never writes (it stamps every append
 * no earlier than the head).
 *
 * <p>
 * The start is checked too. From the oldest retained row ({@link #fromOldest}),
 * it must be the boundary the newest {@value #PRUNE_ACTION} row recorded, or
 * the first row ever written if nothing was pruned. From a checkpoint
 * ({@link Walk#Walk(long, String)}), it must have the recorded seq and
 * record_hash.
 *
 * <p>
 * It cannot prove that the newest rows were not dropped (a truncated tail
 * verifies), or anything against a party able to append or rewrite rows that
 * chain correctly: the hash is not keyed, so the runtime database credential is
 * enough to append. The off-box forward and checkpoints kept where the platform
 * cannot write cover those.
 */
public final class AuditChainVerifier {

	/** The action of the chained row the prune function writes. */
	public static final String PRUNE_ACTION = "audit.prune";

	static final String BOUNDARY_SEQ = "boundary_seq";
	static final String BOUNDARY_PREV_HASH = "boundary_prev_hash";
	static final String BOUNDARY_RECORD_HASH = "boundary_record_hash";

	private AuditChainVerifier() {
	}

	/** The wire name is the API's {@code reason}. */
	public enum Reason {
		RECORD_HASH_MISMATCH, PREV_HASH_MISMATCH, OCCURRED_AT_DECREASING, SEQ_NOT_INCREASING, UNCHAINED_ROW, CHECKPOINT_MISMATCH, CHECKPOINT_NOT_FOUND,
		/**
		 * The oldest retained row is not the newest prune's boundary, or, with no
		 * prune, not the first row ever written.
		 */
		PRUNE_BOUNDARY_MISMATCH;

		public String wireName() {
			return name().toLowerCase(Locale.ROOT);
		}
	}

	/** How the start of a walk was checked; the wire name is the API's. */
	public enum Anchor {
		GENESIS, PRUNE_BOUNDARY, CHECKPOINT,
		/** The first row's prev_hash was taken as given. */
		NONE;

		public String wireName() {
			return name().toLowerCase(Locale.ROOT);
		}
	}

	/** {@code head} is the last row that verified. */
	public record Result(Anchor anchor, Reason reason, String failure, AuditEvent failedAt, long rows, AuditEvent first,
			AuditEvent head) {

		public boolean valid() {
			return reason == null;
		}
	}

	/** Walks rows taking the first one's prev_hash as given. */
	public static Result verify(List<AuditEvent> chainInSeqOrder) {
		return walk(new Walk(), chainInSeqOrder);
	}

	public static Result verifyFromOldest(List<AuditEvent> chainInSeqOrder, AuditEvent newestPrune) {
		return walk(fromOldest(newestPrune), chainInSeqOrder);
	}

	public static Walk fromOldest(AuditEvent newestPrune) {
		return new Walk(newestPrune);
	}

	private static Result walk(Walk walk, List<AuditEvent> rows) {
		for (AuditEvent event : rows) {
			if (!walk.accept(event)) {
				break;
			}
		}
		return walk.result();
	}

	/**
	 * Fed one row at a time in seq order, so a table verifies as a stream in
	 * constant memory. {@link #accept} returns false from the first failure on. Not
	 * thread-safe: one walk, one subscriber.
	 */
	public static final class Walk {

		private final Anchor anchor;
		private final Long expectedSeq;
		private final String expectedPrevHash;
		private final String expectedRecordHash;
		/** For a walk from the oldest row: the prune that left no older row. */
		private final AuditEvent expectedFirst;
		private final boolean anchoredOnOldest;
		private String expectedPrev;
		private Instant prevOccurredAt;
		private long prevSeq = Long.MIN_VALUE;
		private long rows;
		private AuditEvent first;
		private AuditEvent head;
		private Reason reason;
		private String failure;
		private AuditEvent failedAt;

		public Walk() {
			this(Anchor.NONE, null, null, null, null, false);
		}

		public Walk(long checkpointSeq, String checkpointHash) {
			this(Anchor.CHECKPOINT, checkpointSeq, null, checkpointHash, null, false);
		}

		private Walk(AuditEvent newestPrune) {
			this(newestPrune == null ? Anchor.GENESIS : Anchor.PRUNE_BOUNDARY,
					newestPrune == null ? null : boundarySeq(newestPrune),
					newestPrune == null ? AuditRecordHash.GENESIS : boundary(newestPrune, BOUNDARY_PREV_HASH),
					newestPrune == null ? null : boundary(newestPrune, BOUNDARY_RECORD_HASH),
					newestPrune != null && boundarySeq(newestPrune) == null ? newestPrune : null, true);
		}

		private Walk(Anchor anchor, Long expectedSeq, String expectedPrevHash, String expectedRecordHash,
				AuditEvent expectedFirst, boolean anchoredOnOldest) {
			this.anchor = anchor;
			this.expectedSeq = expectedSeq;
			this.expectedPrevHash = expectedPrevHash;
			this.expectedRecordHash = expectedRecordHash;
			this.expectedFirst = expectedFirst;
			this.anchoredOnOldest = anchoredOnOldest;
		}

		public boolean accept(AuditEvent event) {
			if (reason != null) {
				return false;
			}
			boolean firstRow = first == null;
			if (firstRow) {
				first = event;
				if (anchor == Anchor.CHECKPOINT && !expectedSeq.equals(event.seq())) {
					return fail(Reason.CHECKPOINT_NOT_FOUND, "no row has the checkpoint's seq " + expectedSeq, null);
				}
			}
			if (event.recordHash() == null || event.prevHash() == null) {
				return fail(Reason.UNCHAINED_ROW, "unchained row in chain", event);
			}
			if (event.seq() != null) {
				if (event.seq() <= prevSeq) {
					return fail(Reason.SEQ_NOT_INCREASING, "seq not strictly increasing", event);
				}
				prevSeq = event.seq();
			}
			if (!firstRow && !expectedPrev.equals(event.prevHash())) {
				return fail(Reason.PREV_HASH_MISMATCH, "prev_hash link broken", event);
			}
			if (!AuditRecordHash.recordHash(event.prevHash(), event).equals(event.recordHash())) {
				return fail(Reason.RECORD_HASH_MISMATCH, "record_hash mismatch", event);
			}
			if (prevOccurredAt != null && event.occurredAt().isBefore(prevOccurredAt)) {
				return fail(Reason.OCCURRED_AT_DECREASING, "occurred_at earlier than the previous row's", event);
			}
			if (firstRow && !startChecksOut(event)) {
				return fail(anchor == Anchor.CHECKPOINT ? Reason.CHECKPOINT_MISMATCH : Reason.PRUNE_BOUNDARY_MISMATCH,
						anchor == Anchor.CHECKPOINT
								? "record_hash is not the checkpoint's"
								: anchor == Anchor.GENESIS
										? "the oldest row is not the first row ever written, and no prune is recorded"
										: "the oldest row is not the boundary the newest prune recorded",
						event);
			}
			expectedPrev = event.recordHash();
			prevOccurredAt = event.occurredAt();
			head = event;
			rows++;
			return true;
		}

		private boolean startChecksOut(AuditEvent event) {
			if (!anchoredOnOldest) {
				return anchor != Anchor.CHECKPOINT || expectedRecordHash.equalsIgnoreCase(event.recordHash());
			}
			if (expectedFirst != null) {
				return expectedFirst.id().equals(event.id());
			}
			return (expectedSeq == null || expectedSeq.equals(event.seq())) && expectedPrevHash.equals(event.prevHash())
					&& (expectedRecordHash == null || expectedRecordHash.equals(event.recordHash()));
		}

		public Result result() {
			if (reason == null && first == null) {
				if (anchor == Anchor.CHECKPOINT) {
					return new Result(anchor, Reason.CHECKPOINT_NOT_FOUND,
							"no row has the checkpoint's seq " + expectedSeq, null, 0, null, null);
				}
				if (anchor == Anchor.PRUNE_BOUNDARY) {
					// The prune row is itself in the chain, so it cannot be empty.
					return new Result(anchor, Reason.PRUNE_BOUNDARY_MISMATCH, "the chain is empty", null, 0, null,
							null);
				}
			}
			return new Result(anchor, reason, failure, failedAt, rows, first, head);
		}

		private boolean fail(Reason why, String what, AuditEvent at) {
			reason = why;
			failedAt = at;
			failure = at == null ? what : what + " at " + at.id() + (at.seq() == null ? "" : " (seq " + at.seq() + ")");
			return false;
		}

		private static String boundary(AuditEvent prune, String key) {
			JsonNode value = prune.detail() == null ? null : prune.detail().get(key);
			return value == null || value.isNull() ? "" : value.asString();
		}

		private static Long boundarySeq(AuditEvent prune) {
			String seq = boundary(prune, BOUNDARY_SEQ);
			if (seq.isEmpty()) {
				return null;
			}
			try {
				return Long.valueOf(seq);
			} catch (NumberFormatException e) {
				// A malformed boundary matches no row, so the walk reports a mismatch.
				return Long.MIN_VALUE;
			}
		}
	}
}
