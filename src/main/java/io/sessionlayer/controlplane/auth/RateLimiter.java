package io.sessionlayer.controlplane.auth;

import io.sessionlayer.controlplane.auth.AuthProperties.RateLimit;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

@Service
public class RateLimiter {

	private static final String UPSERT = """
			INSERT INTO runtime.auth_rate_limit (bucket, window_start, window_end, count, updated_at)
			VALUES (:bucket, :windowStart, :windowEnd, 1, now())
			ON CONFLICT (bucket) DO UPDATE SET
			  count = CASE WHEN runtime.auth_rate_limit.window_start = :windowStart
			               THEN runtime.auth_rate_limit.count + 1 ELSE 1 END,
			  window_start = :windowStart,
			  window_end = :windowEnd,
			  updated_at = now()
			RETURNING count""";

	private final DatabaseClient db;

	public RateLimiter(DatabaseClient db) {
		this.db = db;
	}

	/**
	 * The bucket suffix for a client address: an IPv4 address as itself, an IPv6
	 * address as its /64, and {@code ""} (one shared bucket) when the address is
	 * unknown. A /64 is what one IPv6 subscriber is typically given, so keying by
	 * /128 would hand each client 2^64 fresh buckets.
	 */
	public static String addressKey(String ip) {
		if (ip == null || ip.isBlank()) {
			return "";
		}
		if (ip.indexOf(':') < 0) {
			return ip;
		}
		try {
			InetAddress address = InetAddress.ofLiteral(ip.trim());
			if (!(address instanceof Inet6Address)) {
				return address.getHostAddress(); // an IPv4-mapped literal
			}
			byte[] prefix = Arrays.copyOf(address.getAddress(), 16);
			Arrays.fill(prefix, 8, 16, (byte) 0);
			return Inet6Address.getByAddress(null, prefix, -1).getHostAddress() + "/64";
		} catch (IllegalArgumentException | UnknownHostException notALiteral) {
			return ip;
		}
	}

	public Mono<Boolean> tryAcquire(String bucket, RateLimit limit) {
		return tryAcquire(bucket, limit.getMax(), limit.getWindow());
	}

	public Mono<Boolean> tryAcquire(String bucket, int max, Duration window) {
		long windowMillis = Math.max(1, window.toMillis());
		Instant windowStart = Instant.ofEpochMilli((System.currentTimeMillis() / windowMillis) * windowMillis);
		return db.sql(UPSERT).bind("bucket", bucket).bind("windowStart", windowStart)
				.bind("windowEnd", windowStart.plusMillis(windowMillis)).map(row -> row.get(0, Long.class)).one()
				.map(count -> count != null && count <= max).onErrorReturn(false);
	}
}
