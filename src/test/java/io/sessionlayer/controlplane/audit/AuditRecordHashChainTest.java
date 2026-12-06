package io.sessionlayer.controlplane.audit;

import static org.assertj.core.api.Assertions.assertThat;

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

class AuditRecordHashChainTest {

	@Test
	void aBatchChainIsTheChainOneSingleAppendPerEventBuilds() {
		List<AuditEvent> events = events(50);
		String head = AuditRecordHash.recordHash(AuditRecordHash.GENESIS, events.getFirst());

		// What record() does per row: link the event onto the current head.
		List<AuditEvent> sequential = new ArrayList<>();
		String prev = head;
		for (AuditEvent event : events) {
			AuditEvent linked = event.withChain(prev, AuditRecordHash.recordHash(prev, event));
			sequential.add(linked);
			prev = linked.recordHash();
		}

		assertThat(AuditRecordHash.chain(head, events)).isEqualTo(sequential);
	}

	@Test
	void twoBatchesInARowAreOneChain() {
		List<AuditEvent> events = events(20);

		List<AuditEvent> first = AuditRecordHash.chain(AuditRecordHash.GENESIS, events.subList(0, 8));
		List<AuditEvent> second = AuditRecordHash.chain(first.getLast().recordHash(), events.subList(8, 20));
		List<AuditEvent> joined = new ArrayList<>(first);
		joined.addAll(second);

		assertThat(joined).isEqualTo(AuditRecordHash.chain(AuditRecordHash.GENESIS, events));
		assertThat(AuditChainVerifier.verify(joined).valid()).isTrue();
	}

	@Test
	void anEmptyListChainsToNothing() {
		assertThat(AuditRecordHash.chain(AuditRecordHash.GENESIS, List.of())).isEmpty();
	}

	private static List<AuditEvent> events(int count) {
		Instant at = Instant.now().truncatedTo(ChronoUnit.MICROS);
		return IntStream.range(0, count).mapToObj(i -> {
			ObjectNode detail = JsonMapper.builder().build().createObjectNode().put("index", Integer.toString(i));
			return AuditEvent.create(at.plusNanos(i * 1000L), "gw", "/srv/file-" + i, "sftp.write", "success", null,
					UUID.randomUUID(), null, null, null, null, i % 2 == 0 ? List.of("sftp") : null, detail);
		}).toList();
	}
}
