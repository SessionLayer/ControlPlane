package io.sessionlayer.controlplane.breakglass;

import io.sessionlayer.controlplane.observability.SecurityAlertMetrics;
import java.util.List;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

@Component
public class BreakglassSecurityAlerts {

	private static final Logger LOG = LoggerFactory.getLogger(BreakglassSecurityAlerts.class);

	private final List<BreakglassSecurityAlertSink> sinks;
	private final SecurityAlertMetrics metrics;

	public BreakglassSecurityAlerts(List<BreakglassSecurityAlertSink> sinks, SecurityAlertMetrics metrics) {
		this.sinks = sinks;
		this.metrics = metrics;
	}

	/**
	 * A registered break-glass key whose signature lacked user verification or
	 * presence. The login was refused; the audit row is the caller's. Counted, so
	 * the SecurityAlertRaised rule pages.
	 */
	public Mono<Void> unverified(String identity, String reason) {
		return Mono.fromRunnable(() -> {
			metrics.alertRaised(SecurityAlertMetrics.BREAKGLASS_UNVERIFIED);
			LOG.error(
					"SECURITY: the break-glass key of {} was presented without its PIN or touch ({}) - refused; "
							+ "treat the authenticator as stolen until its holder confirms otherwise",
					identity, reason);
		});
	}

	// Counted before any sink runs, so the page survives a sink that fails.
	public Mono<Void> authenticated(String identity, UUID nodeId, String sourceIp, String method) {
		return Mono.fromRunnable(() -> metrics.alertRaised(SecurityAlertMetrics.BREAKGLASS_AUTHENTICATED))
				.thenMany(Flux.fromIterable(sinks))
				.flatMap(sink -> sink.authenticated(identity, nodeId, sourceIp, method).onErrorResume(failed -> {
					LOG.error(
							"SECURITY: break-glass alert sink {} FAILED for identity {} ({}) - authentication stands "
									+ "but this alert was not delivered; investigate immediately",
							sink.getClass().getSimpleName(), identity, method, failed);
					return Mono.empty();
				})).then();
	}
}
