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
 * W-85: an appended audit row is stamped no earlier than the chain head, so
 * occurred_at never runs backwards along the chain, unless the writer's clock
 * is so far behind that the head itself is suspect.
 */
class AuditAppendTimeTest {

	private static final Instant HEAD = Instant.parse("2026-12-01T00:00:00.000010Z");

	@Test
	void theClockLagSeriesAreExportedAtZeroAndTheShippedRuleWatchesThem() throws IOException {
		PrometheusMeterRegistry registry = new PrometheusMeterRegistry(PrometheusConfig.DEFAULT);
		new PostgresAuditEventStore(null, null, null, null, null, null, registry, Clock.systemUTC());

		assertThat(registry.scrape()).contains("sessionlayer_audit_append_clock_behind_total{stamped=\"head\"} 0")
				.contains("sessionlayer_audit_append_clock_behind_total{stamped=\"own\"} 0");
		String rules = Files.readString(Path.of("deploy/observability/prometheus-slo-rules.yaml"));
		String rule = rules.substring(rules.indexOf("- alert: AuditClockSkew"));
		assertThat(rule.substring(0, rule.indexOf("runbook_url")))
				.contains("increase(sessionlayer_audit_append_clock_behind_total{stamped=\"own\"}[15m])")
				.contains("severity: warning");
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
	void aClockSlightlyBehindTakesTheHeadsTime() {
		assertThat(PostgresAuditEventStore.notBeforeHead(HEAD.minusMillis(20), HEAD)).isEqualTo(HEAD);
		assertThat(PostgresAuditEventStore.notBeforeHead(HEAD.minus(PostgresAuditEventStore.MAX_CLOCK_LAG), HEAD))
				.isEqualTo(HEAD);
	}

	@Test
	void aClockFarBehindKeepsItsOwnTimeRatherThanFollowAHeadThatMayBeWrong() {
		Instant farBehind = HEAD.minus(PostgresAuditEventStore.MAX_CLOCK_LAG).minusNanos(1000);

		assertThat(PostgresAuditEventStore.notBeforeHead(farBehind, HEAD)).isEqualTo(farBehind);
		assertThat(PostgresAuditEventStore.MAX_CLOCK_LAG).isEqualTo(Duration.ofMinutes(1));
	}
}
