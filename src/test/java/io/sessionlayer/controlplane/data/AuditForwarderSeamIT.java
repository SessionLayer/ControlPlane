package io.sessionlayer.controlplane.data;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sessionlayer.controlplane.audit.AuditChainTestSupport;
import io.sessionlayer.controlplane.audit.AuditChainVerifier;
import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.audit.CapturingAuditForwarder;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;

class AuditForwarderSeamIT extends AbstractDataIT {

	@TestConfiguration
	static class Doubles {
		@Bean
		@Primary
		CapturingAuditForwarder capturingAuditForwarder() {
			return new CapturingAuditForwarder();
		}
	}

	@Autowired
	private AuditEventStore audit;

	@Autowired
	private AuditEventRepository audits;

	@Autowired
	private CapturingAuditForwarder forwarder;

	@Autowired
	private TransactionalOperator tx;

	@Test
	void everyCommittedEventIsShippedOffBoxThroughTheSwappedForwarder() {
		AuditChainTestSupport.Checkpoint start = AuditChainTestSupport.checkpoint(audits);
		UUID session = UUID.randomUUID();
		audit.record("alice@corp", "node-1", "seam.forward", "success", session, null, Map.of("k", "v")).block();

		List<AuditEvent> forwarded = forwarder.captured().stream().filter(e -> "seam.forward".equals(e.action()))
				.toList();
		assertThat(forwarded).hasSize(1);
		assertThat(forwarded.getFirst().recordHash()).isNotNull();
		assertThat(forwarded.getFirst().actor()).isEqualTo("alice@corp");

		List<AuditEvent> chain = AuditChainTestSupport.chainSince(audits, start);
		assertThat(chain).anyMatch(e -> "seam.forward".equals(e.action()));
		assertThat(AuditChainVerifier.verify(chain).valid()).isTrue();
	}

	@Test
	void anEventInACallersTransactionThatRollsBackIsNeverForwarded() {
		String action = "seam.rollback." + UUID.randomUUID();
		Mono<Void> rolledBack = tx
				.transactional(audit.record("alice@corp", "lock-1", action, "success", null, null, Map.of())
						.then(Mono.error(new IllegalStateException("the caller's write failed after the audit"))));

		assertThatThrownBy(rolledBack::block).hasMessageContaining("the caller's write failed");

		assertThat(forwarder.captured()).noneMatch(e -> action.equals(e.action()));
		assertThat(audits.findChainOrdered().collectList().block()).noneMatch(e -> action.equals(e.action()));
	}

	@Test
	void eventsInACallersTransactionAreForwardedAfterItCommitsInChainOrder() {
		String first = "seam.outer.first." + UUID.randomUUID();
		String second = "seam.outer.second." + UUID.randomUUID();
		Mono<List<AuditEvent>> forwardedBeforeCommit = tx
				.transactional(audit.record("alice@corp", "lock-1", first, "success", null, null, Map.of())
						.then(audit.record("alice@corp", "lock-1", second, "success", null, null, Map.of()))
						.then(Mono.fromSupplier(() -> forwarder.captured().stream()
								.filter(e -> first.equals(e.action()) || second.equals(e.action())).toList())));

		assertThat(forwardedBeforeCommit.block()).as("forwarded while the caller's transaction was open").isEmpty();

		List<AuditEvent> forwarded = forwarder.captured().stream()
				.filter(e -> first.equals(e.action()) || second.equals(e.action())).toList();
		assertThat(forwarded).extracting(AuditEvent::action).containsExactly(first, second);
		assertThat(forwarded.get(1).prevHash()).isEqualTo(forwarded.get(0).recordHash());
	}

	@Test
	void aBatchIsForwardedAfterTheCallersTransactionCommitsInListOrder() {
		String prefix = "seam.batch." + UUID.randomUUID() + ".";
		List<AuditRecord> records = List.of(AuditRecord.of("gw", "a", prefix + "1", "success", null, null, Map.of()),
				AuditRecord.of("gw", "b", prefix + "2", "success", null, null, Map.of()),
				AuditRecord.of("gw", "c", prefix + "3", "success", null, null, Map.of()));
		Mono<List<AuditEvent>> forwardedBeforeCommit = tx.transactional(audit.recordAll(records).then(Mono.fromSupplier(
				() -> forwarder.captured().stream().filter(e -> e.action().startsWith(prefix)).toList())));

		assertThat(forwardedBeforeCommit.block()).as("forwarded while the caller's transaction was open").isEmpty();

		List<AuditEvent> forwarded = forwarder.captured().stream().filter(e -> e.action().startsWith(prefix)).toList();
		assertThat(forwarded).extracting(AuditEvent::action).containsExactly(prefix + "1", prefix + "2", prefix + "3");
		assertThat(forwarded.get(1).prevHash()).isEqualTo(forwarded.get(0).recordHash());
		assertThat(forwarded.get(2).prevHash()).isEqualTo(forwarded.get(1).recordHash());
	}

	@Test
	void aBatchInACallersTransactionThatRollsBackIsNeitherStoredNorForwarded() {
		String action = "seam.batch.rollback." + UUID.randomUUID();
		Mono<Void> rolledBack = tx.transactional(audit
				.recordAll(List.of(AuditRecord.of("gw", "a", action, "success", null, null, Map.of()),
						AuditRecord.of("gw", "b", action, "success", null, null, Map.of())))
				.then(Mono.error(new IllegalStateException("the caller's write failed after the audit"))));

		assertThatThrownBy(rolledBack::block).hasMessageContaining("the caller's write failed");

		assertThat(forwarder.captured()).noneMatch(e -> action.equals(e.action()));
		assertThat(audits.findChainOrdered().collectList().block()).noneMatch(e -> action.equals(e.action()));
	}
}
