package io.sessionlayer.controlplane.authz;

import io.sessionlayer.controlplane.data.runtime.SessionLeaseRepository;
import io.sessionlayer.controlplane.observability.SloMetrics;
import java.time.Duration;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * The session-limit housekeeping sweep. It ends abandoned sessions - ones whose
 * Gateway crashed before sending NotifySessionEnd, so their lease lapsed (see
 * {@link SessionLifecycleService#endAbandoned}) - and then releases any other
 * lease left unreleased past its expiry. Both use the same grace past expiry,
 * so a Gateway that was only briefly cut off can still extend in time.
 */
@Component
@ConditionalOnProperty(value = "sessionlayer.session-limits.reaper.enabled", havingValue = "true", matchIfMissing = true)
public class SessionLeaseReaper {

	static final Duration MIN_GRACE = Duration.ofMinutes(1);

	private static final Logger LOG = LoggerFactory.getLogger(SessionLeaseReaper.class);

	private final SessionLeaseRepository leases;
	private final SessionLifecycleService sessions;
	private final SessionLimitProperties properties;
	private final SloMetrics metrics;

	public SessionLeaseReaper(SessionLeaseRepository leases, SessionLifecycleService sessions,
			SessionLimitProperties properties, SloMetrics metrics) {
		this.leases = leases;
		this.sessions = sessions;
		this.properties = properties;
		this.metrics = metrics;
	}

	@Scheduled(fixedDelayString = "${sessionlayer.session-limits.reaper.interval:PT1H}", initialDelayString = "${sessionlayer.session-limits.reaper.interval:PT1H}")
	public void sweep() {
		Instant now = Instant.now();
		Instant cutoff = now.minus(effectiveGrace());
		// Sessions first: ending one releases its lease and records that in its
		// session.end row; the lease pass then catches leases without a session.
		Mono<Void> abandonedSessions = sessions.endAbandoned(now, cutoff).doOnNext(ended -> {
			if (ended > 0) {
				LOG.warn("session-lease reaper ended {} abandoned session(s): their lease lapsed without a "
						+ "session-end from their Gateway", ended);
			}
		}).onErrorResume(error -> {
			LOG.warn("session-lease reaper could not end abandoned sessions (retrying next cycle): {}",
					error.toString());
			return Mono.empty();
		}).then();
		try {
			abandonedSessions.then(leases.reapExpired(now, cutoff)).doOnNext(reaped -> {
				metrics.recordLeasesReaped(reaped);
				if (reaped > 0) {
					LOG.info("session-lease reaper released {} leaked (expired, unreleased) lease(s)", reaped);
				}
			}).onErrorResume(error -> {
				LOG.warn("session-lease reaper failed (the concurrency count already ignores expired leases): {}",
						error.toString());
				return Mono.empty();
			}).block(Duration.ofSeconds(30));
		} catch (RuntimeException blockTimeout) {
			LOG.warn("session-lease reaper timed out (the concurrency count already ignores expired leases): {}",
					blockTimeout.toString());
		}
	}

	private Duration effectiveGrace() {
		Duration configured = properties.getReaper().getGrace();
		if (configured == null || configured.compareTo(MIN_GRACE) < 0) {
			LOG.warn(
					"sessionlayer.session-limits.reaper.grace={} is below the {} floor - clamping (a near-zero "
							+ "grace could reap a live RunToTtl lease between extensions and under-count)",
					configured, MIN_GRACE);
			return MIN_GRACE;
		}
		return configured;
	}
}
