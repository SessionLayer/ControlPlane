package io.sessionlayer.controlplane.grpc;

import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.authz.LockFeedProperties;
import io.sessionlayer.controlplane.data.runtime.AccessLock;
import io.sessionlayer.controlplane.data.runtime.AccessLockRepository;
import io.sessionlayer.controlplane.grpc.v1.LockEvent;
import io.sessionlayer.controlplane.grpc.v1.LockRemoval;
import io.sessionlayer.controlplane.grpc.v1.LockSnapshot;
import java.time.Instant;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Sinks;

@Component
public class LockFeedHub {

	private static final Logger LOG = LoggerFactory.getLogger(LockFeedHub.class);

	private final AccessLockRepository locks;
	private final LockFeedProperties properties;
	// Direct, never buffered: a buffering multicast sink would replay deltas to the
	// next subscriber, so a Gateway failing over to this replica would get deltas
	// older than its opening snapshot, and a stale Added tears down a session the
	// snapshot already allows. Nothing is lost: the change is committed before it
	// is
	// published, so the snapshot every new stream opens with already holds it.
	// Per-stream buffering is LockFeedService's, and each stream subscribes with
	// unbounded demand, so best effort never drops a delta for a subscribed stream.
	private final Sinks.Many<LockEvent> sink = Sinks.many().multicast().directBestEffort();

	private final long feedEpoch = System.currentTimeMillis();

	private final IdentityMatching identities;

	public LockFeedHub(AccessLockRepository locks, LockFeedProperties properties, IdentityMatching identities) {
		this.locks = locks;
		this.properties = properties;
		this.identities = identities;
	}

	public void publishAdded(AccessLock lock) {
		emit(LockEvent.newBuilder().setAdded(LockCodec.toProto(lock, identities)).build());
	}

	public void publishRemoved(UUID lockId) {
		emit(LockEvent.newBuilder().setRemoved(LockRemoval.newBuilder().setLockId(lockId.toString()).build()).build());
	}

	Flux<LockEvent> liveEvents() {
		return sink.asFlux();
	}

	public int currentSubscribers() {
		return sink.currentSubscriberCount();
	}

	/**
	 * The full lock set as the database holds it when the returned Mono is
	 * subscribed: the source of truth shared by every replica. It keeps locks that
	 * expired within {@code expired-retention}: the Gateway honours a lock for its
	 * own expiry skew past {@code expires_at}, and a lock that expired between two
	 * resyncs must still reach a Gateway on another replica to tear its sessions
	 * down. The Gateway applies expiry itself.
	 */
	Mono<LockEvent> snapshotEvent() {
		return Mono.defer(() -> locks.findNotExpiredBefore(Instant.now().minus(properties.getExpiredRetention()))
				.map(lock -> LockCodec.toProto(lock, identities)).collectList()
				.map(list -> LockEvent.newBuilder()
						.setSnapshot(LockSnapshot.newBuilder().addAllLocks(list).setFeedEpoch(feedEpoch).build())
						.build()));
	}

	// Best-effort: must never block or fail the already-committed CRUD path. Access
	// is serialized (Sinks are single-writer). No subscriber is the normal state of
	// a replica no Gateway streams from. Any other non-OK result is diagnostic
	// only:
	// a dropped delta is covered by the next snapshot, and a terminal failure
	// breaks
	// each per-connection stream (LockFeedService) so the Gateway reconnects and
	// RESYNCs. Deltas reach only this replica's streams; the periodic resync
	// carries
	// a change made on another replica.
	private void emit(LockEvent event) {
		Sinks.EmitResult result;
		synchronized (sink) {
			result = sink.tryEmitNext(event);
		}
		if (result == Sinks.EmitResult.FAIL_ZERO_SUBSCRIBER) {
			LOG.debug("lock feed hub has no streams; delta not needed (every new stream opens with a snapshot)");
		} else if (result.isFailure()) {
			LOG.warn("lock feed hub emit returned {} - delta not fanned out to currently-connected streams", result);
		}
	}
}
