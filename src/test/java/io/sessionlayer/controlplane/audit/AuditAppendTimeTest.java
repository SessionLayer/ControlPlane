package io.sessionlayer.controlplane.audit;

import static org.assertj.core.api.Assertions.assertThat;

import io.micrometer.prometheusmetrics.PrometheusConfig;
import io.micrometer.prometheusmetrics.PrometheusMeterRegistry;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import org.junit.jupiter.api.Test;

/**
 * W-85: an appended audit row is stamped no earlier than the chain head, with no
 * exception for a clock far behind, so occurred_at never runs backwards along the
 * chain. Skew past a threshold is counted for the shipped alert.
 */
class AuditAppendTimeTest {

	private static final Instant HEAD = Instant.parse("2026-12-01T00:00:00.000010Z");

	@Test
	void theClockSkewSeriesAreExportedAtZeroAndTheShippedRuleWatchesThem() throws IOException {
		PrometheusMeterRegistry registry = new PrometheusMeterRegistry(PrometheusConfig.DEFAULT);
		new PostgresAuditEventStore(null, null, null, null, null, null, registry, Clock.systemUTC());

		assertThat(registry.scrape())
				.contains("sessionlayer_audit_append_clock_behind_total{over_threshold=\"false\"} 0")
				.contains("sessionlayer_audit_append_clock_behind_total{over_threshold=\"true\"} 0");
		String rules = Files.readString(Path.of("deploy/observability/prometheus-slo-rules.yaml"));
		String rule = rules.substring(rules.indexOf("- alert: AuditClockSkew"));
		assertThat(rule.substring(0, rule.indexOf("runbook_url")))
				.contains("increase(sessionlayer_audit_append_clock_behind_total{over_threshold=\"true\"}[15m])")
				.contains("severity: warning");
		assertThat(PostgresAuditEventStore.CLOCK_SKEW_THRESHOLD).isEqualTo(Duration.ofSeconds(1));
	}

	@Test
	void aClockAtOrPastTheHeadKeepsItsOwnTime() {
		Instant later = HEAD.plusMillis(3);

		assertThat(PostgresAuditEventStore.notBeforeHead(later, HEAD)).isEqualTo(later);
		assertThat(PostgresAuditEventStore.notBeforeHead(HEAD, HEAD)).isEqualTo(HEAD);
	}

	@Test
	void theFirstRowEverKeepsItsOwnTime() {
		assertThat(PostgresAuditEventStore.notBeforeHead(HEAD, null)).isEqualTo(HEAD);
	}

	@Test
	void aClockBehindTakesTheHeadsTimeHoweverFarBehind() {
		assertThat(PostgresAuditEventStore.notBeforeHead(HEAD.minusMillis(20), HEAD)).isEqualTo(HEAD);
		assertThat(PostgresAuditEventStore.notBeforeHead(HEAD.minus(Duration.ofDays(400)), HEAD)).isEqualTo(HEAD);
	}
}
