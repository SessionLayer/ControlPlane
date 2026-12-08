package io.sessionlayer.controlplane.gateway;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * The allowed ProxyJump hop decisions ({@code runtime.proxy_jump_hop}): each is
 * the single-use authority for one Gateway host certificate, bound to the
 * Gateway that obtained it, the node it was decided for and an expiry a few
 * seconds out.
 *
 * <p>
 * Both the expiry and its check use the database clock, so a Control Plane
 * replica whose clock drifts can neither stretch a window nor shorten one
 * another replica opened. Consumption is one conditional {@code UPDATE}: of two
 * requests naming one hop, exactly one gets the row back.
 */
@Component
public class ProxyJumpHops {

	private static final String RECORD = """
			INSERT INTO runtime.proxy_jump_hop (id, gateway_id, node_id, identity, expires_at)
			VALUES (:id, :gatewayId, :nodeId, :identity, now() + make_interval(secs => :windowSeconds))
			RETURNING expires_at""";

	private static final String CONSUME = """
			UPDATE runtime.proxy_jump_hop SET consumed_at = now()
			WHERE id = :id AND consumed_at IS NULL
			RETURNING gateway_id, node_id, identity, expires_at, expires_at > now() AS live""";

	private final DatabaseClient db;

	public ProxyJumpHops(DatabaseClient db) {
		this.db = db;
	}

	/** A hop decision as recorded, at the moment it was consumed. */
	public record Hop(UUID gatewayId, UUID nodeId, String identity, Instant expiresAt, boolean live) {
	}

	/**
	 * Records an allowed hop decision and returns when it stops being usable. Run
	 * it inside the transaction that audits the decision.
	 */
	public Mono<Instant> record(UUID id, UUID gatewayId, UUID nodeId, String identity, Duration window) {
		return db.sql(RECORD).bind("id", id).bind("gatewayId", gatewayId).bind("nodeId", nodeId)
				.bind("identity", identity).bind("windowSeconds", (double) window.toMillis() / 1000)
				.map(row -> row.get("expires_at", Instant.class)).one();
	}

	/**
	 * Consumes the hop decision {@code id} and returns it as it was recorded, or
	 * nothing when there is no such decision or it was already consumed. Consumed
	 * whatever the caller then decides, so a hop is never used twice.
	 */
	public Mono<Hop> consume(UUID id) {
		return db.sql(CONSUME).bind("id", id)
				.map(row -> new Hop(row.get("gateway_id", UUID.class), row.get("node_id", UUID.class),
						row.get("identity", String.class), row.get("expires_at", Instant.class),
						Boolean.TRUE.equals(row.get("live", Boolean.class))))
				.one();
	}
}
