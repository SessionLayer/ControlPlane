package io.sessionlayer.controlplane.groups;

import jakarta.annotation.PostConstruct;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * IdP group membership for SSH authorization ({@code sessionlayer.groups.*}).
 *
 * <ul>
 * <li><b>snapshot-ttl</b> - how long an IdP group assertion counts as current,
 * measured from the token's {@code iat}. Default 12h: one working day with
 * margin, so a user who signs in once a day keeps group-based access all day,
 * while a group change made at the IdP reaches SSH within half a day even if
 * the user never signs in again (at the next sign-in it applies at once). Floor
 * 1m.</li>
 * <li><b>stale-policy</b> - what an expired or missing assertion means for
 * group-targeted deny rules, locks and session limits. {@code deny} (default):
 * unknown membership is treated as membership, so they apply (deny fails
 * closed). {@code last-known}: only the last asserted groups count, so a user
 * whose assertion is missing escapes them. Allow rules never select on unknown
 * membership under either policy.</li>
 * <li><b>max-lock-expansion</b> - the most identities the CP names in one group
 * lock on one Gateway's lock feed (only that Gateway's live sessions count).
 * Past it the lock goes to that Gateway for all its sessions ({@code all}),
 * because a partial list would leave members' live sessions running. Default
 * 10000.</li>
 * </ul>
 */
@ConfigurationProperties(prefix = "sessionlayer.groups")
public class GroupSnapshotProperties {

	static final Duration MIN_SNAPSHOT_TTL = Duration.ofMinutes(1);

	public enum StalePolicy {
		DENY, LAST_KNOWN
	}

	private Duration snapshotTtl = Duration.ofHours(12);

	private StalePolicy stalePolicy = StalePolicy.DENY;

	private int maxLockExpansion = 10_000;

	@PostConstruct
	void validate() {
		if (snapshotTtl == null || snapshotTtl.compareTo(MIN_SNAPSHOT_TTL) < 0) {
			throw new IllegalStateException(
					"sessionlayer.groups.snapshot-ttl must be at least " + MIN_SNAPSHOT_TTL + ", was " + snapshotTtl);
		}
		if (stalePolicy == null) {
			throw new IllegalStateException("sessionlayer.groups.stale-policy must be deny or last-known");
		}
		if (maxLockExpansion < 1) {
			throw new IllegalStateException(
					"sessionlayer.groups.max-lock-expansion must be positive, was " + maxLockExpansion);
		}
	}

	public Duration getSnapshotTtl() {
		return snapshotTtl;
	}

	public void setSnapshotTtl(Duration snapshotTtl) {
		this.snapshotTtl = snapshotTtl;
	}

	public StalePolicy getStalePolicy() {
		return stalePolicy;
	}

	public void setStalePolicy(StalePolicy stalePolicy) {
		this.stalePolicy = stalePolicy;
	}

	public int getMaxLockExpansion() {
		return maxLockExpansion;
	}

	public void setMaxLockExpansion(int maxLockExpansion) {
		this.maxLockExpansion = maxLockExpansion;
	}
}
