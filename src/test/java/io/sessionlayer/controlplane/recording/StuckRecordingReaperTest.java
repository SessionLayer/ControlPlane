package io.sessionlayer.controlplane.recording;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import java.time.Duration;
import java.time.Instant;
import java.util.function.BiFunction;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.r2dbc.core.RowsFetchSpec;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

class StuckRecordingReaperTest {

	private final DatabaseClient db = mock(DatabaseClient.class);
	private final DatabaseClient.GenericExecuteSpec spec = mock(DatabaseClient.GenericExecuteSpec.class);
	private final TransactionalOperator tx = mock(TransactionalOperator.class);

	@Test
	void aStaleAfterBelowTheFloorIsClampedSoARetryingGatewayIsNeverOvertaken() {
		RowsFetchSpec<Object> rows = noRows();
		when(spec.map(any(BiFunction.class))).thenReturn(rows);
		Instant now = Instant.now();

		reaper(Duration.ofSeconds(30)).reap(now).block();

		ArgumentCaptor<Object> cutoff = ArgumentCaptor.forClass(Object.class);
		verify(spec).bind(eq("cutoff"), cutoff.capture());
		assertThat(cutoff.getValue()).isEqualTo(now.minus(StuckRecordingReaper.MIN_STALE_AFTER));
	}

	@Test
	void theConfiguredStaleAfterSetsTheCutoff() {
		RowsFetchSpec<Object> rows = noRows();
		when(spec.map(any(BiFunction.class))).thenReturn(rows);
		Instant now = Instant.now();

		reaper(Duration.ofHours(3)).reap(now).block();

		verify(spec).bind("cutoff", now.minus(Duration.ofHours(3)));
	}

	@Test
	void aFailedSweepIsLoggedNotThrownOntoTheSchedulingPool() {
		RowsFetchSpec<Object> rows = mock(RowsFetchSpec.class);
		when(rows.all()).thenReturn(Flux.error(new IllegalStateException("db down")));
		when(spec.map(any(BiFunction.class))).thenReturn(rows);

		assertThatCode(() -> reaper(Duration.ofHours(1)).sweep()).doesNotThrowAnyException();
	}

	@SuppressWarnings("unchecked")
	private StuckRecordingReaper reaper(Duration staleAfter) {
		when(db.sql(anyString())).thenReturn(spec);
		when(spec.bind(anyString(), any())).thenReturn(spec);
		when(tx.transactional(any(Mono.class))).thenAnswer(invocation -> invocation.getArgument(0));
		return new StuckRecordingReaper(db, mock(NodeRepository.class), mock(AuditEventStore.class), tx, staleAfter);
	}

	@SuppressWarnings("unchecked")
	private static RowsFetchSpec<Object> noRows() {
		RowsFetchSpec<Object> rows = mock(RowsFetchSpec.class);
		when(rows.all()).thenReturn(Flux.empty());
		return rows;
	}
}
