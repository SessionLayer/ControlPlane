package io.sessionlayer.controlplane.agent;

import io.sessionlayer.controlplane.observability.SecurityAlertMetrics;
import java.util.List;
import java.util.UUID;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

@Component
public class AgentSecurityAlerts {

	private final List<AgentSecurityAlertSink> sinks;
	private final SecurityAlertMetrics metrics;

	public AgentSecurityAlerts(List<AgentSecurityAlertSink> sinks, SecurityAlertMetrics metrics) {
		this.sinks = sinks;
		this.metrics = metrics;
	}

	// Counted before any sink runs, so the page survives a sink that fails.
	public Mono<Void> cloneDetected(UUID agentId, UUID nodeId, long expectedGeneration, long presentedGeneration) {
		return Mono.fromRunnable(() -> metrics.alertRaised(SecurityAlertMetrics.AGENT_CLONE_DETECTED))
				.thenMany(Flux.fromIterable(sinks))
				.flatMap(sink -> sink.cloneDetected(agentId, nodeId, expectedGeneration, presentedGeneration)
						.onErrorResume(failed -> Mono.empty()))
				.then();
	}
}
