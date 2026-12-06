package io.sessionlayer.controlplane.authz;

import io.sessionlayer.controlplane.data.runtime.AccessLockRepository;
import java.time.Duration;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * Deletes {@code access_lock} rows that expired more than
 * {@code sessionlayer.locks.expired-retention} ago. Nothing else removes an
 * expired lock, and every Authorize and every lock-feed snapshot reads the
 * table, so without this it only grows. Rows still inside the retention window
 * are kept: the lock-feed snapshot carries them so a lock that expired between
 * two resyncs still tears its sessions down on every replica's Gateways. Every
 * replica runs the prune; the delete is idempotent.
 */
@Component
@ConditionalOnProperty(value = "sessionlayer.locks.prune.enabled", havingValue = "true", matchIfMissing = true)
public class ExpiredLockPruner {

	private static final Logger LOG = LoggerFactory.getLogger(ExpiredLockPruner.class);

	private final AccessLockRepository locks;
	private final LockFeedProperties properties;

	public ExpiredLockPruner(AccessLockRepository locks, LockFeedProperties properties) {
		this.locks = locks;
		this.properties = properties;
	}

	@Scheduled(fixedDelayString = "${sessionlayer.locks.prune.interval:PT5M}", initialDelayString = "${sessionlayer.locks.prune.interval:PT5M}")
	public void prune() {
		Instant cutoff = Instant.now().minus(properties.getExpiredRetention());
		try {
			locks.deleteExpiredBefore(cutoff).doOnNext(pruned -> {
				if (pruned > 0) {
					LOG.info("expired-lock prune deleted {} lock(s) expired before {}", pruned, cutoff);
				}
			}).onErrorResume(error -> {
				LOG.warn("expired-lock prune failed (expired locks are already ignored when matching): {}",
						error.toString());
				return Mono.empty();
			}).block(Duration.ofSeconds(30));
		} catch (RuntimeException blockTimeout) {
			LOG.warn("expired-lock prune timed out (expired locks are already ignored when matching): {}",
					blockTimeout.toString());
		}
	}
}
