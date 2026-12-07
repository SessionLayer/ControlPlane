package io.sessionlayer.controlplane.observability;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import java.util.List;
import org.springframework.stereotype.Component;

/**
 * {@code sessionlayer.security.alerts}
 * ({@code sessionlayer_security_alerts_total} in Prometheus), one series per
 * alert {@code kind}: the metric the shipped {@code SecurityAlertRaised} rule
 * pages on. It counts every alert raised, independently of the alert sinks, so
 * a sink that fails (the audit store, a webhook) still leaves the page.
 *
 * <p>
 * Every kind is registered at zero at startup. A counter that first appears
 * with value 1 has no earlier sample, and {@code increase()} over it is 0, so
 * the first alert after a restart would never page.
 */
@Component
public class SecurityAlertMetrics {

	static final String SECURITY_ALERTS = "sessionlayer.security.alerts";
	static final String TAG_KIND = "kind";

	/** A break-glass credential authenticated (FR-ACC-6). */
	public static final String BREAKGLASS_AUTHENTICATED = "breakglass_authenticated";

	/** An agent presented a superseded credential generation (FR-JOIN-5). */
	public static final String AGENT_CLONE_DETECTED = "agent_clone_detected";

	/**
	 * A registered break-glass key signed without its PIN or its touch: what a
	 * stolen authenticator looks like (FR-ACC-6).
	 */
	public static final String BREAKGLASS_UNVERIFIED = "breakglass_unverified";

	static final List<String> KINDS = List.of(BREAKGLASS_AUTHENTICATED, AGENT_CLONE_DETECTED, BREAKGLASS_UNVERIFIED);

	private final MeterRegistry registry;

	public SecurityAlertMetrics(MeterRegistry registry) {
		this.registry = registry;
		KINDS.forEach(this::counter);
	}

	public void alertRaised(String kind) {
		if (!KINDS.contains(kind)) {
			throw new IllegalArgumentException("unknown security alert kind: " + kind);
		}
		counter(kind).increment();
	}

	private Counter counter(String kind) {
		return Counter.builder(SECURITY_ALERTS).tag(TAG_KIND, kind)
				.description("Security alerts raised, by kind; each one should page a human").register(registry);
	}
}
