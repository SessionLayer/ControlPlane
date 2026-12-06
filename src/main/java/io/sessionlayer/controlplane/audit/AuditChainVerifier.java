package io.sessionlayer.controlplane.audit;

import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import java.util.List;
import java.util.Locale;

/**
 * Verifies the audit_event hash chain: record_hash = SHA-256(prev_hash ||
 * canonical(event)), recomputed from each row's content, in seq order. Proves
 * no row inside the walked range was altered, removed, or reordered. It cannot
 * prove the newest rows were not dropped wholesale - a truncated tail still
 * verifies - so durability of the tail rests on the WORM store and the off-box
 * forward, not on this check.
 *
 * <p>
 * A walk starts at the first row it is given and takes that row's prev_hash as
 * given: retention drops whole monthly partitions, so after a prune the oldest
 * retained row's prev_hash names a row that no longer exists.
 * {@link Result#startsAtGenesis()} says whether the walk began at the first row
 * ever written. A checkpoint - a row's seq and the record_hash recorded for it
 * earlier, somewhere the platform cannot write - anchors the start instead.
 */
public final class AuditChainVerifier {

	private AuditChainVerifier() {
	}

	/** Why a walk stopped. The wire name is the API's {@code reason}. */
	public enum Reason {
		/** The row's content does not recompute to its record_hash. */
		RECORD_HASH_MISMATCH,
		/** The row's prev_hash is not the previous row's record_hash. */
		PREV_HASH_MISMATCH, SEQ_NOT_INCREASING, UNCHAINED_ROW,
		/** The checkpoint row does not recompute to the recorded hash. */
		CHECKPOINT_MISMATCH,
		/** No row has the checkpoint's seq. */
		CHECKPOINT_NOT_FOUND;

		public String wireName() {
			return name().toLowerCase(Locale.ROOT);
		}
	}

	/**
	 * The outcome of a walk: the first failure, if any, and the row it stopped at;
	 * how many rows verified; the first row walked; and the head, the last row that
	 * verified.
	 */
	public record Result(Reason reason, String failure, AuditEvent failedAt, long rows, AuditEvent first,
			AuditEvent head) {

		public boolean valid() {
			return reason == null;
		}

		/** The walk began at the first row ever written. */
		public boolean startsAtGenesis() {
			return first != null && AuditRecordHash.GENESIS.equals(first.prevHash());
		}
	}

	public static Result verify(List<AuditEvent> chainInSeqOrder) {
		Walk walk = new Walk();
		for (AuditEvent event : chainInSeqOrder) {
			if (!walk.accept(event)) {
				break;
			}
		}
		return walk.result();
	}

	/**
	 * A walk fed one row at a time in seq order, so a whole table can be verified
	 * as a stream in constant memory. {@link #accept} returns false from the first
	 * failure on. Not thread-safe: one walk, one subscriber.
	 */
	public static final class Walk {

		private final Long checkpointSeq;
		private final String checkpointHash;
		private String expectedPrev;
		private long prevSeq = Long.MIN_VALUE;
		private long rows;
		private AuditEvent first;
		private AuditEvent head;
		private Reason reason;
		private String failure;
		private AuditEvent failedAt;

		/** A walk that takes the first row's prev_hash as given. */
		public Walk() {
			this.checkpointSeq = null;
			this.checkpointHash = null;
		}

		/**
		 * A walk anchored at a checkpoint: the first row must have seq
		 * {@code checkpointSeq} and recompute to {@code checkpointHash}.
		 */
		public Walk(long checkpointSeq, String checkpointHash) {
			this.checkpointSeq = checkpointSeq;
			this.checkpointHash = checkpointHash;
		}

		public boolean accept(AuditEvent event) {
			if (reason != null) {
				return false;
			}
			if (first == null) {
				first = event;
				if (checkpointSeq != null && !checkpointSeq.equals(event.seq())) {
					return fail(Reason.CHECKPOINT_NOT_FOUND, "no row has the checkpoint's seq " + checkpointSeq, null);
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
			if (expectedPrev != null && !expectedPrev.equals(event.prevHash())) {
				return fail(Reason.PREV_HASH_MISMATCH, "prev_hash link broken", event);
			}
			if (!AuditRecordHash.recordHash(event.prevHash(), event).equals(event.recordHash())) {
				return fail(Reason.RECORD_HASH_MISMATCH, "record_hash mismatch", event);
			}
			if (rows == 0 && checkpointHash != null && !checkpointHash.equalsIgnoreCase(event.recordHash())) {
				return fail(Reason.CHECKPOINT_MISMATCH, "record_hash is not the checkpoint's", event);
			}
			expectedPrev = event.recordHash();
			head = event;
			rows++;
			return true;
		}

		public Result result() {
			if (reason == null && first == null && checkpointSeq != null) {
				return new Result(Reason.CHECKPOINT_NOT_FOUND, "no row has the checkpoint's seq " + checkpointSeq, null,
						0, null, null);
			}
			return new Result(reason, failure, failedAt, rows, first, head);
		}

		private boolean fail(Reason why, String what, AuditEvent at) {
			reason = why;
			failedAt = at;
			failure = at == null ? what : what + " at " + at.id() + (at.seq() == null ? "" : " (seq " + at.seq() + ")");
			return false;
		}
	}
}
