package io.sessionlayer.controlplane.auth;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.support.AbstractAuthIT;
import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.r2dbc.core.DatabaseClient;

/**
 * The hourly maintenance prune deletes a rate-limit bucket only once its window
 * has ended. A fixed cut-off on the window's start reset every window longer
 * than the cut-off, so a limit of N per day behaved as N per hour.
 */
class RateLimitPruneIT extends AbstractAuthIT {

	@Autowired
	RateLimiter rateLimiter;
	@Autowired
	AuthMaintenanceService maintenance;
	@Autowired
	DatabaseClient db;

	/** A six-hour window two hours in started before any one-hour cut-off. */
	@Test
	void aMultiHourWindowKeepsItsCountUntilItEnds() {
		String open = "prune-open:" + UUID.randomUUID();
		String ended = "prune-ended:" + UUID.randomUUID();
		insert(open, "now() - interval '2 hours'", "now() + interval '4 hours'");
		insert(ended, "now() - interval '7 hours'", "now() - interval '1 hour'");

		maintenance.pruneHourly();

		assertThat(count(open)).isEqualTo(5);
		assertThat(count(ended)).isNull();
	}

	/**
	 * End to end through the limiter: a spent bucket stays spent across a prune for
	 * as long as its window lasts. The window is aligned to the epoch, so a
	 * century-long one began decades before any cut-off measured from now.
	 */
	@Test
	void aSpentBucketStaysSpentAcrossAPrune() {
		String bucket = "prune-spent:" + UUID.randomUUID();
		Duration century = Duration.ofDays(36_500);
		assertThat(rateLimiter.tryAcquire(bucket, 1, century).block()).isTrue();
		assertThat(rateLimiter.tryAcquire(bucket, 1, century).block()).isFalse();

		maintenance.pruneHourly();

		assertThat(rateLimiter.tryAcquire(bucket, 1, century).block()).isFalse();
	}

	private void insert(String bucket, String windowStart, String windowEnd) {
		db.sql("INSERT INTO runtime.auth_rate_limit (bucket, window_start, window_end, count) VALUES (:bucket, "
				+ windowStart + ", " + windowEnd + ", 5)").bind("bucket", bucket).fetch().rowsUpdated().block();
	}

	private Integer count(String bucket) {
		return db.sql("SELECT count FROM runtime.auth_rate_limit WHERE bucket = :bucket").bind("bucket", bucket)
				.map(row -> row.get(0, Integer.class)).one().block();
	}
}
