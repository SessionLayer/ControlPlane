package io.sessionlayer.controlplane.authz;

import jakarta.validation.constraints.AssertTrue;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

@Validated
@ConfigurationProperties(prefix = "sessionlayer.locks")
public class LockFeedProperties {

	private Duration heartbeatInterval = Duration.ofSeconds(10);

	private int streamBufferCapacity = 512;

	/**
	 * How often every open lock stream is re-sent a full snapshot read from the
	 * database. A replica's live deltas reach only the Gateways streaming from that
	 * replica; this resync is what carries a lock created or released on another
	 * replica to them, so it bounds cross-replica propagation.
	 */
	private Duration resyncInterval = Duration.ofSeconds(10);

	/**
	 * How long a lock stays in snapshots (and in the table) after it expires. It
	 * must outlast a resync interval, so a lock that expires between two snapshots
	 * still reaches every Gateway and tears its sessions down, and it covers the
	 * Gateway's own expiry skew, so a resync never drops a lock the Gateway still
	 * honours. Rows expired for longer are pruned.
	 */
	private Duration expiredRetention = Duration.ofSeconds(60);

	public Duration getHeartbeatInterval() {
		return heartbeatInterval;
	}

	public void setHeartbeatInterval(Duration heartbeatInterval) {
		this.heartbeatInterval = heartbeatInterval;
	}

	public int getStreamBufferCapacity() {
		return streamBufferCapacity;
	}

	public void setStreamBufferCapacity(int streamBufferCapacity) {
		this.streamBufferCapacity = streamBufferCapacity;
	}

	public Duration getResyncInterval() {
		return resyncInterval;
	}

	public void setResyncInterval(Duration resyncInterval) {
		this.resyncInterval = resyncInterval;
	}

	public Duration getExpiredRetention() {
		return expiredRetention;
	}

	public void setExpiredRetention(Duration expiredRetention) {
		this.expiredRetention = expiredRetention;
	}

	@AssertTrue(message = "sessionlayer.locks.resync-interval must be positive and sessionlayer.locks.expired-retention "
			+ "at least twice the resync interval, or a short-lived lock can expire unseen between two snapshots")
	public boolean isRetentionCoveringResync() {
		return resyncInterval != null && expiredRetention != null && resyncInterval.isPositive()
				&& expiredRetention.compareTo(resyncInterval.multipliedBy(2)) >= 0;
	}
}
