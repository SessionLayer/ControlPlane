package io.sessionlayer.controlplane.authz;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.sessionlayer.controlplane.data.runtime.SessionLeaseRepository;
import io.sessionlayer.controlplane.observability.SloMetrics;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import reactor.core.publisher.Mono;

class SessionLeaseJobHardeningTest {

	@Test
	void aFailedGaugeRefreshCountsAndKeepsTheLastValue() {
		SessionLeaseRepository leases = mock(SessionLeaseRepository.class);
		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		SloMetrics metrics = new SloMetrics(registry);
		when(leases.countLive(any(Instant.class))).thenReturn(Mono.just(7L))
				.thenReturn(Mono.error(new IllegalStateException("db down")));
		SessionLeaseGaugeRefresher refresher = new SessionLeaseGaugeRefresher(leases, metrics);

		refresher.refresh();
		assertThat(registry.find("sessionlayer.session.lease.live").gauge().value()).isEqualTo(7.0);
		assertThat(refreshFailures(registry)).isZero();

		refresher.refresh();
		assertThat(refreshFailures(registry)).isEqualTo(1.0);
		assertThat(registry.find("sessionlayer.session.lease.live").gauge().value()).isEqualTo(7.0);
	}

	@Test
	void theReaperFloorsABelowMinimumGrace() {
		assertThat(sweepGrace(Duration.ZERO)).isEqualTo(SessionLeaseReaper.MIN_GRACE);
	}

	@Test
	void theReaperKeepsAnOperatorGraceAboveTheFloor() {
		assertThat(sweepGrace(Duration.ofMinutes(5))).isEqualTo(Duration.ofMinutes(5));
	}

	@Test
	void abandonedSessionsAreEndedWithTheSameGraceBeforeLeakedLeasesAreReleased() {
		SessionLeaseRepository leases = mock(SessionLeaseRepository.class);
		SessionLifecycleService sessions = mock(SessionLifecycleService.class);
		SessionLimitProperties properties = new SessionLimitProperties();
		properties.getReaper().setGrace(Duration.ofMinutes(7));
		when(sessions.endAbandoned(any(Instant.class), any(Instant.class))).thenReturn(Mono.just(2L));
		when(leases.reapExpired(any(Instant.class), any(Instant.class))).thenReturn(Mono.just(0));

		new SessionLeaseReaper(leases, sessions, properties, new SloMetrics(new SimpleMeterRegistry())).sweep();

		ArgumentCaptor<Instant> now = ArgumentCaptor.forClass(Instant.class);
		ArgumentCaptor<Instant> cutoff = ArgumentCaptor.forClass(Instant.class);
		InOrder order = inOrder(sessions, leases);
		order.verify(sessions).endAbandoned(now.capture(), cutoff.capture());
		order.verify(leases).reapExpired(now.getValue(), cutoff.getValue());
		assertThat(Duration.between(cutoff.getValue(), now.getValue())).isEqualTo(Duration.ofMinutes(7));
	}

	@Test
	void aFailedAbandonedSessionPassStillReleasesLeakedLeases() {
		SessionLeaseRepository leases = mock(SessionLeaseRepository.class);
		SessionLifecycleService sessions = mock(SessionLifecycleService.class);
		when(sessions.endAbandoned(any(Instant.class), any(Instant.class)))
				.thenReturn(Mono.error(new IllegalStateException("db down")));
		when(leases.reapExpired(any(Instant.class), any(Instant.class))).thenReturn(Mono.just(1));

		new SessionLeaseReaper(leases, sessions, new SessionLimitProperties(),
				new SloMetrics(new SimpleMeterRegistry())).sweep();

		verify(leases).reapExpired(any(Instant.class), any(Instant.class));
	}

	private static Duration sweepGrace(Duration configured) {
		SessionLeaseRepository leases = mock(SessionLeaseRepository.class);
		SessionLifecycleService sessions = mock(SessionLifecycleService.class);
		SessionLimitProperties properties = new SessionLimitProperties();
		properties.getReaper().setGrace(configured);
		when(sessions.endAbandoned(any(Instant.class), any(Instant.class))).thenReturn(Mono.just(0L));
		when(leases.reapExpired(any(Instant.class), any(Instant.class))).thenReturn(Mono.just(0));

		new SessionLeaseReaper(leases, sessions, properties, new SloMetrics(new SimpleMeterRegistry())).sweep();

		ArgumentCaptor<Instant> now = ArgumentCaptor.forClass(Instant.class);
		ArgumentCaptor<Instant> cutoff = ArgumentCaptor.forClass(Instant.class);
		verify(leases).reapExpired(now.capture(), cutoff.capture());
		return Duration.between(cutoff.getValue(), now.getValue());
	}

	private static double refreshFailures(SimpleMeterRegistry registry) {
		Counter counter = registry.find("sessionlayer.session.lease.live.refresh.failed").counter();
		return counter == null ? 0 : counter.count();
	}
}
