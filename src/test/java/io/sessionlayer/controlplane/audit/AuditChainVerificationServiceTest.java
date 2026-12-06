package io.sessionlayer.controlplane.audit;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.audit.AuditChainVerificationService.VerificationBusyException;
import io.sessionlayer.controlplane.audit.AuditChainVerifier.Anchor;
import io.sessionlayer.controlplane.audit.AuditChainVerifier.Reason;
import io.sessionlayer.controlplane.audit.AuditChainVerifier.Result;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Sinks;
import reactor.test.StepVerifier;

/**
 * W-85: one verification at a time per replica, and every verification is
 * audited as audit.verify with its outcome.
 */
class AuditChainVerificationServiceTest {

	private final StubStore store = new StubStore();
	private final AuditChainVerificationService service = new AuditChainVerificationService(store);

	@Test
	void aSecondVerificationWhileOneRunsIsRefusedAndTheGateReopens() {
		Sinks.One<AuditEventStore.ChainPage> slow = Sinks.one();
		store.next = slow.asMono();
		StepVerifier first = StepVerifier.create(service.verify("auditor", null, null, 10)).expectNextCount(1)
				.expectComplete().verifyLater();

		StepVerifier.create(service.verify("auditor", null, null, 10)).expectError(VerificationBusyException.class)
				.verify();

		slow.tryEmitValue(page(validResult(), true));
		first.verify();
		store.next = Mono.just(page(validResult(), true));
		StepVerifier.create(service.verify("auditor", null, null, 10)).expectNextCount(1).verifyComplete();
	}

	@Test
	void theGateReopensAfterAFailedWalk() {
		store.next = Mono.error(new IllegalStateException("database down"));
		StepVerifier.create(service.verify("auditor", null, null, 10)).expectError(IllegalStateException.class)
				.verify();

		store.next = Mono.just(page(validResult(), true));
		StepVerifier.create(service.verify("auditor", null, null, 10)).expectNextCount(1).verifyComplete();
	}

	@Test
	void aVerifiedWalkIsAuditedAsSuccess() {
		store.next = Mono.just(page(validResult(), true));

		service.verify("auditor", 42L, "a".repeat(64), 500).block();

		assertThat(store.recorded).singleElement().satisfies(rec -> {
			assertThat(rec.actor()).isEqualTo("auditor");
			assertThat(rec.action()).isEqualTo("audit.verify");
			assertThat(rec.outcome()).isEqualTo("success");
			assertThat(rec.detail()).containsEntry("from_seq", "42").containsEntry("checkpoint", "true")
					.containsEntry("max_rows", "500").containsEntry("anchor", "genesis")
					.containsEntry("complete", "true").doesNotContainKey("reason");
		});
	}

	@Test
	void aBrokenChainIsAuditedAsFailureWithTheRow() {
		AuditEvent bad = AuditEvent.create(java.time.Instant.now(), "mallory", null, "x.y", "success", null, null, null,
				null, null, null, null, null);
		store.next = Mono.just(page(
				new Result(Anchor.GENESIS, Reason.RECORD_HASH_MISMATCH, "record_hash mismatch", bad, 3, null, null),
				false));

		service.verify("auditor", null, null, 10).block();

		assertThat(store.recorded).singleElement().satisfies(rec -> {
			assertThat(rec.outcome()).isEqualTo("failure");
			assertThat(rec.detail()).containsEntry("from_seq", "oldest").containsEntry("reason", "record_hash_mismatch")
					.containsEntry("failed_audit_event_id", bad.id().toString()).containsEntry("rows_verified", "3");
		});
	}

	private static Result validResult() {
		return new Result(Anchor.GENESIS, null, null, null, 0, null, null);
	}

	private static AuditEventStore.ChainPage page(Result result, boolean complete) {
		return new AuditEventStore.ChainPage(result, complete);
	}

	private static final class StubStore implements AuditEventStore {

		volatile Mono<ChainPage> next = Mono.empty();
		final List<AuditRecord> recorded = new CopyOnWriteArrayList<>();

		@Override
		public Mono<Void> record(AuditRecord record) {
			return Mono.fromRunnable(() -> recorded.add(record));
		}

		@Override
		public Mono<Void> recordChange(String actor, String subject, String action, Map<String, String> detail,
				Object before, Object after) {
			return Mono.error(new UnsupportedOperationException());
		}

		@Override
		public Mono<AuditPage> search(AuditQuery query) {
			return Mono.error(new UnsupportedOperationException());
		}

		@Override
		public Mono<AuditEvent> findById(UUID id) {
			return Mono.error(new UnsupportedOperationException());
		}

		@Override
		public Mono<Result> verifyChain() {
			return Mono.error(new UnsupportedOperationException());
		}

		@Override
		public Mono<ChainPage> verifyChain(Long fromSeq, String checkpointHash, int maxRows) {
			return next;
		}
	}
}
