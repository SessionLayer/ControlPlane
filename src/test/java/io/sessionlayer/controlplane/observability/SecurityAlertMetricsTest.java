package io.sessionlayer.controlplane.observability;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.micrometer.prometheusmetrics.PrometheusConfig;
import io.micrometer.prometheusmetrics.PrometheusMeterRegistry;
import io.sessionlayer.controlplane.agent.AgentSecurityAlertSink;
import io.sessionlayer.controlplane.agent.AgentSecurityAlerts;
import io.sessionlayer.controlplane.breakglass.BreakglassSecurityAlertSink;
import io.sessionlayer.controlplane.breakglass.BreakglassSecurityAlerts;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;

/**
 * FR-ACC-6, FR-JOIN-5: every break-glass authentication and every agent clone
 * detection counts in {@code sessionlayer_security_alerts_total{kind}}, which
 * the shipped {@code SecurityAlertRaised} rule pages on - even when the alert
 * sinks fail.
 */
class SecurityAlertMetricsTest {

	private final PrometheusMeterRegistry registry = new PrometheusMeterRegistry(PrometheusConfig.DEFAULT);
	private final SecurityAlertMetrics metrics = new SecurityAlertMetrics(registry);

	@Test
	void everyKindIsExportedAtZeroFromStartup() {
		String scrape = registry.scrape();

		assertThat(scrape).contains("sessionlayer_security_alerts_total{kind=\"breakglass_authenticated\"} 0")
				.contains("sessionlayer_security_alerts_total{kind=\"agent_clone_detected\"} 0")
				.contains("sessionlayer_security_alerts_total{kind=\"breakglass_unverified\"} 0");
	}

	@Test
	void aBreakglassAuthenticationCountsEvenWhenItsSinkFails() {
		BreakglassSecurityAlertSink failing = (identity, nodeId, sourceIp, method) -> Mono
				.error(new IllegalStateException("audit store down"));
		BreakglassSecurityAlerts alerts = new BreakglassSecurityAlerts(List.of(failing), metrics);

		alerts.authenticated("alice", UUID.randomUUID(), "203.0.113.9", "fido2").block();

		assertThat(count(SecurityAlertMetrics.BREAKGLASS_AUTHENTICATED)).isEqualTo(1.0);
		assertThat(count(SecurityAlertMetrics.AGENT_CLONE_DETECTED)).isZero();
	}

	@Test
	void aCloneDetectionCountsEvenWhenItsSinkFails() {
		AgentSecurityAlertSink failing = (agentId, nodeId, expected, presented) -> Mono
				.error(new IllegalStateException("audit store down"));
		AgentSecurityAlerts alerts = new AgentSecurityAlerts(List.of(failing), metrics);

		alerts.cloneDetected(UUID.randomUUID(), UUID.randomUUID(), 4, 3).block();
		alerts.cloneDetected(UUID.randomUUID(), UUID.randomUUID(), 7, 6).block();

		assertThat(count(SecurityAlertMetrics.AGENT_CLONE_DETECTED)).isEqualTo(2.0);
	}

	@Test
	void anUnknownKindIsRefusedRatherThanMintingASeries() {
		assertThatThrownBy(() -> metrics.alertRaised("alice@corp")).isInstanceOf(IllegalArgumentException.class);
		assertThat(registry.find(SecurityAlertMetrics.SECURITY_ALERTS).counters())
				.hasSize(SecurityAlertMetrics.KINDS.size());
	}

	@Test
	void theShippedRulePagesOnTheExportedMetric() throws IOException {
		String rules = Files.readString(Path.of("deploy/observability/prometheus-slo-rules.yaml"));
		String rule = rules.substring(rules.indexOf("- alert: SecurityAlertRaised"));

		assertThat(rule).contains("increase(sessionlayer_security_alerts_total[5m])").contains("by (kind)")
				.contains("severity: critical");
		assertThat(registry.scrape()).contains("sessionlayer_security_alerts_total{");
	}

	private double count(String kind) {
		return registry.get(SecurityAlertMetrics.SECURITY_ALERTS).tag(SecurityAlertMetrics.TAG_KIND, kind).counter()
				.count();
	}
}
