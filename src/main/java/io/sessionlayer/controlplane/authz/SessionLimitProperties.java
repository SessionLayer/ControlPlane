package io.sessionlayer.controlplane.authz;

import jakarta.annotation.PostConstruct;
import java.time.Duration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Session-limit configuration ({@code sessionlayer.session-limits.*}).
 *
 * <ul>
 * <li><b>default-max-concurrent</b> / <b>default-max-session-seconds</b> /
 * <b>default-idle-timeout-seconds</b> - deployment pins for the cluster-default
 * session-limit knobs stored in {@code operator_settings.default_*}. A fresh
 * install seeds that row with 10 concurrent sessions per identity, a 900 s idle
 * timeout and a 28800 s maximum session (the {@code DEFAULT_*} constants of
 * {@link io.sessionlayer.controlplane.data.config.OperatorSettings}), so unset
 * here means those values, or whatever an operator has since set through the
 * API. Set ⇒ reconciled into that column at bootstrap and authoritative on each
 * boot (the API then refuses to change it). A set value must be positive: "no
 * limit" is a cleared column, which the API's omit-to-clear writes and which a
 * decision context carries as 0, never a configured 0. Per-identity overrides
 * live in {@code config.session_limit_policy}.</li>
 * <li><b>lease-extension</b> - the SERVER-authoritative window
 * {@code ExtendSessionLease} re-stamps a live lease's {@code expires_at} to
 * (exact accounting: a RunToTtl session outliving grant_expiry keeps its slot
 * while the Gateway re-extends ahead of expiry; the request carries no
 * duration, so a client can never park a lease in the far future). Default
 * 15m.</li>
 * <li><b>reaper.grace</b> - how far past a lease's {@code expires_at} the
 * leaked- lease sweep waits before releasing it (belt, so a just-expiring
 * still-active lease is never touched; default = the lease-extension
 * window).</li>
 * </ul>
 *
 * <p>
 * Reap-safety invariant (held BY CONSTRUCTION): transient under-count recovers
 * via next extend (GREATEST guard); permanent loss requires CP partition &gt;
 * lease-extension/2 + reaper.grace. Grace floored to window; Gateway self-heal
 * wins partitions &lt; window+grace (~&gt;22.5m at defaults). Window floored
 * 60s (below ~10s collapses under Gateway 5s cadence).
 */
@ConfigurationProperties(prefix = "sessionlayer.session-limits")
public class SessionLimitProperties {

	static final Duration MIN_LEASE_EXTENSION = Duration.ofSeconds(60);

	private static final Logger LOG = LoggerFactory.getLogger(SessionLimitProperties.class);

	private Integer defaultMaxConcurrent;

	private Integer defaultMaxSessionSeconds;

	private Integer defaultIdleTimeoutSeconds;

	private Duration leaseExtension = Duration.ofMinutes(15);

	private final Reaper reaper = new Reaper();

	@PostConstruct
	void applyFloors() {
		requirePositive("default-max-concurrent", defaultMaxConcurrent);
		requirePositive("default-max-session-seconds", defaultMaxSessionSeconds);
		requirePositive("default-idle-timeout-seconds", defaultIdleTimeoutSeconds);
		if (leaseExtension == null || leaseExtension.compareTo(MIN_LEASE_EXTENSION) < 0) {
			LOG.warn(
					"sessionlayer.session-limits.lease-extension={} is below the {} floor - clamping (a tiny "
							+ "window collapses under the Gateway extend cadence and the concurrency count flickers)",
					leaseExtension, MIN_LEASE_EXTENSION);
			leaseExtension = MIN_LEASE_EXTENSION;
		}
		if (reaper.grace == null || reaper.grace.compareTo(leaseExtension) < 0) {
			if (reaper.grace != null) {
				LOG.warn("sessionlayer.session-limits.reaper.grace={} is below the lease-extension window {} - "
						+ "clamping to the window (reap-safety: the Gateway's extend self-heal must win any CP "
						+ "partition shorter than window + grace)", reaper.grace, leaseExtension);
			}
			reaper.grace = leaseExtension;
		}
	}

	// Refused at startup rather than at the column CHECK during the bootstrap
	// reconcile, where it would surface as an opaque constraint violation.
	private static void requirePositive(String property, Integer value) {
		if (value != null && value <= 0) {
			throw new IllegalStateException("sessionlayer.session-limits." + property + "=" + value
					+ " must be positive. Leave it unset to keep the stored value; a limit is removed by clearing "
					+ "it through /v1/operator-settings, not by setting 0.");
		}
	}

	public Integer getDefaultMaxConcurrent() {
		return defaultMaxConcurrent;
	}

	public void setDefaultMaxConcurrent(Integer defaultMaxConcurrent) {
		this.defaultMaxConcurrent = defaultMaxConcurrent;
	}

	public Integer getDefaultMaxSessionSeconds() {
		return defaultMaxSessionSeconds;
	}

	public void setDefaultMaxSessionSeconds(Integer defaultMaxSessionSeconds) {
		this.defaultMaxSessionSeconds = defaultMaxSessionSeconds;
	}

	public Integer getDefaultIdleTimeoutSeconds() {
		return defaultIdleTimeoutSeconds;
	}

	public void setDefaultIdleTimeoutSeconds(Integer defaultIdleTimeoutSeconds) {
		this.defaultIdleTimeoutSeconds = defaultIdleTimeoutSeconds;
	}

	public Duration getLeaseExtension() {
		return leaseExtension;
	}

	public void setLeaseExtension(Duration leaseExtension) {
		this.leaseExtension = leaseExtension;
	}

	public Reaper getReaper() {
		return reaper;
	}

	public static class Reaper {

		private Duration grace;

		public Duration getGrace() {
			return grace;
		}

		public void setGrace(Duration grace) {
			this.grace = grace;
		}
	}
}
