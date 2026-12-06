package io.sessionlayer.controlplane.audit;

import io.sessionlayer.controlplane.audit.AuditEventStore.ChainPage;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

/**
 * W-85: verifies a page of the audit chain on request, one walk at a time on
 * this replica, and audits every verification as {@code audit.verify}.
 *
 * <p>
 * A walk reads and rehashes up to {@value #MAX_ROWS} rows; letting callers run
 * them side by side would turn an audit read into a database load lever, so a
 * second call while one runs is refused ({@link VerificationBusyException}) and
 * the caller retries. The gate is per replica, not cluster-wide: each replica
 * runs at most one.
 */
@Service
public class AuditChainVerificationService {

	public static final int DEFAULT_MAX_ROWS = 10_000;
	public static final int MAX_ROWS = 50_000;

	static final String VERIFY_ACTION = "audit.verify";

	private final AuditEventStore store;
	private final AtomicBoolean running = new AtomicBoolean();

	public AuditChainVerificationService(AuditEventStore store) {
		this.store = store;
	}

	/** Thrown when a verification is already running on this replica. */
	public static final class VerificationBusyException extends RuntimeException {

		VerificationBusyException() {
			super("an audit chain verification is already running on this Control Plane replica; retry later");
		}
	}

	/**
	 * One page of a walk (see
	 * {@link AuditEventStore#verifyChain(Long, String, int)}), audited as
	 * {@code audit.verify} by {@code actor}: {@code success} when it verified,
	 * {@code failure} when it found a break.
	 */
	public Mono<ChainPage> verify(String actor, Long fromSeq, String checkpointHash, int maxRows) {
		return Mono.defer(() -> {
			if (!running.compareAndSet(false, true)) {
				return Mono.error(new VerificationBusyException());
			}
			return store.verifyChain(fromSeq, checkpointHash, maxRows)
					.flatMap(
							page -> store
									.record(actor, null, VERIFY_ACTION, page.result().valid() ? "success" : "failure",
											null, null, detail(fromSeq, checkpointHash, maxRows, page))
									.thenReturn(page))
					.doFinally(signal -> running.set(false));
		});
	}

	private static Map<String, String> detail(Long fromSeq, String checkpointHash, int maxRows, ChainPage page) {
		AuditChainVerifier.Result result = page.result();
		Map<String, String> detail = new LinkedHashMap<>();
		detail.put("from_seq", fromSeq == null ? "oldest" : fromSeq.toString());
		detail.put("checkpoint", Boolean.toString(checkpointHash != null));
		detail.put("max_rows", Integer.toString(maxRows));
		detail.put("anchor", result.anchor().wireName());
		detail.put("rows_verified", Long.toString(result.rows()));
		detail.put("complete", Boolean.toString(page.complete()));
		if (result.head() != null) {
			detail.put("head_seq", String.valueOf(result.head().seq()));
			detail.put("head_record_hash", result.head().recordHash());
		}
		if (!result.valid()) {
			detail.put("reason", result.reason().wireName());
			if (result.failedAt() != null) {
				detail.put("failed_audit_event_id", result.failedAt().id().toString());
				detail.put("failed_seq", String.valueOf(result.failedAt().seq()));
			}
		}
		return detail;
	}
}
