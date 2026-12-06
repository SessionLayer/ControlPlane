package io.sessionlayer.controlplane.machine;

import io.sessionlayer.controlplane.observability.SloMetrics;
import java.time.Duration;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Keeps {@code sessionlayer.machine.credentials.expiring} current, so an alert
 * can fire while a credential still has two weeks left. Hourly is ample for a
 * 14-day horizon; a failed refresh leaves the last value and retries next hour.
 */
@Component
public class CredentialExpiryGaugeRefresher {

	private static final Logger LOG = LoggerFactory.getLogger(CredentialExpiryGaugeRefresher.class);

	private final MachineIdentityService machineIdentity;
	private final SloMetrics metrics;

	public CredentialExpiryGaugeRefresher(MachineIdentityService machineIdentity, SloMetrics metrics) {
		this.machineIdentity = machineIdentity;
		this.metrics = metrics;
	}

	@Scheduled(fixedDelayString = "PT1H", initialDelayString = "PT1M")
	public void refresh() {
		try {
			machineIdentity.countExpiringSoon(Instant.now()).doOnNext(metrics::updateExpiringCredentials)
					.onErrorResume(error -> {
						LOG.warn("expiring-credential gauge refresh failed (gauge is now stale): {}", error.toString());
						return reactor.core.publisher.Mono.empty();
					}).block(Duration.ofSeconds(30));
		} catch (RuntimeException blockTimeout) {
			LOG.warn("expiring-credential gauge refresh failed (gauge is now stale): {}", blockTimeout.toString());
		}
	}
}
