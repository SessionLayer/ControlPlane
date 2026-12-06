package io.sessionlayer.controlplane.data;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.audit.AuditChainTestSupport;
import io.sessionlayer.controlplane.audit.AuditChainVerifier;
import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.audit.AuditRecordHash;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/**
 * {@link AuditEventStore#recordAll} appends a run of the hash chain in one
 * lock, one head read and set-based inserts. It must be indistinguishable from
 * the same records written one {@code record()} at a time.
 */
class AuditBatchAppendIT extends AbstractDataIT {

	@Autowired
	private AuditEventStore audit;

	@Autowired
	private AuditEventRepository audits;

	@Test
	void aBatchWritesTheRowsSequentialRecordsWriteFieldForField() {
		UUID sequentialSession = UUID.randomUUID();
		UUID batchSession = UUID.randomUUID();
		UUID correlation = UUID.randomUUID();
		UUID node = UUID.randomUUID();
		for (AuditRecord record : varied(sequentialSession, correlation, node)) {
			audit.record(record).block();
		}
		audit.recordAll(varied(batchSession, correlation, node)).block();

		List<AuditEvent> sequential = inSeqOrder(sequentialSession);
		List<AuditEvent> batch = inSeqOrder(batchSession);
		assertThat(batch).hasSameSizeAs(sequential).hasSize(4);
		for (int i = 0; i < batch.size(); i++) {
			AuditEvent a = sequential.get(i);
			AuditEvent b = batch.get(i);
			assertThat(b.actor()).isEqualTo(a.actor());
			assertThat(b.subject()).isEqualTo(a.subject());
			assertThat(b.action()).isEqualTo(a.action());
			assertThat(b.outcome()).isEqualTo(a.outcome());
			assertThat(b.correlationId()).isEqualTo(a.correlationId());
			assertThat(b.nodeId()).isEqualTo(a.nodeId());
			assertThat(b.nodeLabels()).isEqualTo(a.nodeLabels());
			assertThat(b.sourceIp()).isEqualTo(a.sourceIp());
			assertThat(b.accessModel()).isEqualTo(a.accessModel());
			assertThat(b.capabilities()).isEqualTo(a.capabilities());
			assertThat(b.detail()).isEqualTo(a.detail());
			assertThat(b.version()).isEqualTo(a.version()).isZero();
			assertThat(b.createdAt()).isNotNull();
			assertThat(b.occurredAt()).isNotNull();
			assertThat(b.prevHash()).isNotNull();
			// The stored row recomputes to its stored hash, so a jsonb or array
			// round trip did not change what was hashed.
			assertThat(AuditRecordHash.recordHash(b.prevHash(), b)).isEqualTo(b.recordHash());
		}
	}

	@Test
	void theBatchBuildsTheChainSequentialRecordsBuildForTheSameInputs() {
		UUID session = UUID.randomUUID();
		for (AuditRecord record : varied(session, UUID.randomUUID(), UUID.randomUUID())) {
			audit.record(record).block();
		}
		List<AuditEvent> sequential = inSeqOrder(session);
		List<AuditEvent> unchained = sequential.stream().map(e -> e.withChain(null, null)).toList();

		List<AuditEvent> rechained = AuditRecordHash.chain(sequential.getFirst().prevHash(), unchained);

		assertThat(rechained).extracting(AuditEvent::prevHash)
				.containsExactlyElementsOf(sequential.stream().map(AuditEvent::prevHash).toList());
		assertThat(rechained).extracting(AuditEvent::recordHash)
				.containsExactlyElementsOf(sequential.stream().map(AuditEvent::recordHash).toList());
	}

	@Test
	void aBatchIsOneContiguousRunOfTheChainInListOrder() {
		AuditChainTestSupport.Checkpoint start = AuditChainTestSupport.checkpoint(audits);
		UUID session = UUID.randomUUID();
		List<AuditRecord> records = IntStream.range(0, 2500)
				.mapToObj(i -> AuditRecord.builder("gw", "/srv/file-" + i, "sftp.write", "success").session(session)
						.detail(Map.of("index", Integer.toString(i))).build())
				.toList();

		audit.recordAll(records).block();

		List<AuditEvent> batch = inSeqOrder(session);
		assertThat(batch).extracting(AuditEvent::subject)
				.containsExactlyElementsOf(records.stream().map(AuditRecord::subject).toList());
		for (int i = 1; i < batch.size(); i++) {
			assertThat(batch.get(i).prevHash()).isEqualTo(batch.get(i - 1).recordHash());
		}
		assertThat(AuditChainVerifier.verify(AuditChainTestSupport.chainSince(audits, start)).valid()).isTrue();
	}

	// The chain lock is what keeps the run contiguous: concurrent single records
	// land before or after it, never inside, and the chain still verifies.
	@Test
	void aBatchRacingSingleRecordsKeepsOneValidChain() {
		AuditChainTestSupport.Checkpoint start = AuditChainTestSupport.checkpoint(audits);
		UUID batchSession = UUID.randomUUID();
		UUID singleSession = UUID.randomUUID();
		List<AuditRecord> records = IntStream.range(0, 1500).mapToObj(
				i -> AuditRecord.builder("gw", "batch-" + i, "sftp.write", "success").session(batchSession).build())
				.toList();

		Mono<Void> batch = audit.recordAll(records).subscribeOn(Schedulers.boundedElastic());
		Mono<Void> singles = Flux.range(0, 40)
				.flatMap(i -> audit.record(
						AuditRecord.builder("gw", "single-" + i, "sftp.read", "success").session(singleSession).build())
						.subscribeOn(Schedulers.boundedElastic()), 8)
				.then();
		Mono.when(batch, singles).block();

		List<AuditEvent> run = inSeqOrder(batchSession);
		long first = run.getFirst().seq();
		long last = run.getLast().seq();
		assertThat(inSeqOrder(singleSession)).hasSize(40)
				.allSatisfy(single -> assertThat(single.seq() < first || single.seq() > last)
						.as("single record seq %d outside the batch run [%d, %d]", single.seq(), first, last).isTrue());
		assertThat(AuditChainVerifier.verify(AuditChainTestSupport.chainSince(audits, start)).valid()).isTrue();
	}

	@Test
	void anEmptyBatchWritesNothing() {
		long before = audits.count().block();

		audit.recordAll(List.of()).block();

		assertThat(audits.count().block()).isEqualTo(before);
	}

	// Every optional column both set and unset, so a binding that drops a type or
	// a value shows up as a field mismatch.
	private static List<AuditRecord> varied(UUID session, UUID correlation, UUID node) {
		List<AuditRecord> records = new ArrayList<>();
		records.add(AuditRecord.builder("gw-1", "/etc/app.conf", "sftp.write", "success").session(session).node(node)
				.correlationId(correlation).accessModel("jit").nodeLabels(Map.of("env", "prod"))
				.detail(Map.of("path", "/etc/app.conf", "size", "128")).build());
		records.add(AuditRecord.builder("gw-1", "db.internal:5432", "port_forward.closed", "success").session(session)
				.capabilities(List.of("port_forward_local")).sourceIp("203.0.113.7").detail(Map.of("bytes_in", "2048"))
				.build());
		records.add(AuditRecord.builder("gw-1", null, "tunnel.unknown", "failure").session(session).build());
		records.add(AuditRecord.builder("gw-1", "x11", "x11_forward.closed", "denied").session(session)
				.capabilities(List.of("x11")).nodeLabels(Map.of()).detail(Map.of()).build());
		return records;
	}

	private List<AuditEvent> inSeqOrder(UUID session) {
		return audits.findBySessionId(session).collectList().block().stream()
				.sorted(Comparator.comparing(AuditEvent::seq)).toList();
	}
}
