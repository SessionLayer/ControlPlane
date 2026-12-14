package io.sessionlayer.controlplane.grpc;

import io.grpc.stub.ServerCallStreamObserver;
import io.grpc.stub.StreamObserver;
import io.sessionlayer.controlplane.authz.LockFeedProperties;
import io.sessionlayer.controlplane.data.runtime.GatewayIdentity;
import io.sessionlayer.controlplane.data.runtime.GatewayIdentityRepository;
import io.sessionlayer.controlplane.gateway.GatewayRequestException;
import io.sessionlayer.controlplane.groups.GroupLockExpansion;
import io.sessionlayer.controlplane.grpc.v1.Heartbeat;
import io.sessionlayer.controlplane.grpc.v1.LockEvent;
import io.sessionlayer.controlplane.grpc.v1.LockFeedGrpc;
import io.sessionlayer.controlplane.grpc.v1.StreamLocksRequest;
import io.sessionlayer.controlplane.mtls.CertificateFingerprints;
import io.sessionlayer.controlplane.mtls.MtlsContext;
import io.sessionlayer.controlplane.mtls.MtlsPeer;
import io.sessionlayer.controlplane.mtls.MtlsProperties;
import java.time.Instant;
import java.util.UUID;
import java.util.function.Function;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import reactor.core.Disposable;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.publisher.Sinks;
import reactor.util.concurrent.Queues;

/**
 * The lock deny-list stream pushed to Gateways. On subscribe the Gateway gets
 * one authoritative {@code LockSnapshot} (a full RESYNC), then live add/remove
 * deltas from this replica's {@link LockFeedHub} interleaved with heartbeats
 * and a fresh snapshot every {@code sessionlayer.locks.resync-interval}.
 *
 * <p>
 * The hub is in-process, so a lock created or released through another replica
 * produces no delta here. The periodic snapshot, read from the shared database,
 * brings it to this replica's Gateways: every snapshot is a full resync that
 * tears down the live sessions it matches. Cross-replica propagation is
 * therefore bounded by the resync interval, with no database notification
 * channel.
 *
 * <p>
 * The whole fleet-wide lock set goes to every Gateway, which matches locally
 * against its signed decision contexts; there is no per-Gateway filtering.
 */
@Service
public class LockFeedService extends LockFeedGrpc.LockFeedImplBase {

	private static final Logger LOG = LoggerFactory.getLogger(LockFeedService.class);

	private final LockFeedHub hub;
	private final LockFeedProperties properties;
	private final MtlsProperties mtlsProperties;
	private final GatewayIdentityRepository gatewayIdentities;
	private final GroupLockExpansion groupLocks;

	public LockFeedService(LockFeedHub hub, LockFeedProperties properties, MtlsProperties mtlsProperties,
			GatewayIdentityRepository gatewayIdentities, GroupLockExpansion groupLocks) {
		this.hub = hub;
		this.properties = properties;
		this.mtlsProperties = mtlsProperties;
		this.gatewayIdentities = gatewayIdentities;
		this.groupLocks = groupLocks;
	}

	@Override
	public void streamLocks(StreamLocksRequest request, StreamObserver<LockEvent> observer) {
		MtlsPeer peer = MtlsContext.peer();
		ServerCallStreamObserver<LockEvent> server = (ServerCallStreamObserver<LockEvent>) observer;
		UUID callerGatewayId = peer == null ? null : peer.gatewayId();
		String presentedFingerprint = (peer == null || peer.certificate() == null)
				? null
				: CertificateFingerprints.sha256Hex(peer.certificate());

		// The whole-fleet deny-list is sensitive recon (which identities, nodes and
		// principals are locked), so the stream requires an ACTIVE Gateway with a
		// pinned
		// fingerprint, as the sign paths do; a locked or superseded-cert Gateway, or
		// any
		// agent, gets a generic PERMISSION_DENIED before any snapshot.
		// Every event passes through the group-lock expansion in order (concatMap), so
		// a
		// group lock reaches the Gateway naming the identities it covers among that
		// Gateway's own sessions at send time.
		Flux<LockEvent> stream = requireActiveGateway(callerGatewayId, presentedFingerprint)
				.flatMapMany(gw -> lockStream(gw.id()).concatMap(event -> groupLocks.expand(event, gw.id())));
		ServerStreamBridge.forward(stream, server, "StreamLocks");
	}

	private Mono<GatewayIdentity> requireActiveGateway(UUID callerGatewayId, String presentedFingerprint) {
		if (callerGatewayId == null || presentedFingerprint == null) {
			return Mono.error(denied());
		}
		return gatewayIdentities.findById(callerGatewayId).switchIfEmpty(Mono.error(denied())).flatMap(gw -> {
			boolean active = "active".equals(gw.status());
			boolean pinned = presentedFingerprint.equals(gw.fingerprint())
					|| presentedFingerprint.equals(gw.prevFingerprint());
			return active && pinned ? Mono.just(gw) : Mono.error(denied());
		});
	}

	private static GatewayRequestException denied() {
		return new GatewayRequestException(GatewayRequestException.Reason.PERMISSION_DENIED, "lock feed refused");
	}

	Flux<LockEvent> lockStream(UUID gatewayId) {
		LOG.debug("lock feed opened for gateway {}", gatewayId);
		return Flux.defer(() -> {
			// Subscribe to the live multicast before reading the snapshot: a lock created
			// during the read lands in this buffer and is emitted right after it, so no add
			// is lost (the Gateway dedups by lock_id). The buffer is bounded: an overflow
			// (a
			// stalled Gateway) fails the stream, forcing a reconnect and full resync rather
			// than a silently dropped deny.
			Sinks.Many<LockEvent> buffer = Sinks.many().unicast()
					.onBackpressureBuffer(Queues.<LockEvent>get(properties.getStreamBufferCapacity()).get());
			// Fail the client stream if the shared hub terminates, on error or an
			// unexpected
			// onComplete: coasting on heartbeats after the delta source died would look
			// healthy while missing every new lock (fail open). Breaking the stream makes
			// the Gateway reconnect and RESYNC (fail closed). A routine disconnect disposes
			// the pump (a cancel), so this never fires then.
			Disposable pump = hub.liveEvents().subscribe(event -> bufferEmit(buffer, event), buffer::tryEmitError,
					() -> buffer.tryEmitError(new IllegalStateException("lock feed source terminated")));
			// After the opening snapshot every message goes through one ordered lane
			// (concatMap): a resync's read completes and its snapshot is sent before any
			// delta that arrived during the read. The Gateway replaces its set on a
			// snapshot, so a delta overtaken by an older snapshot would be undone; held
			// back, it is re-applied on top. A delta that went out first was published
			// after its commit, so the read after it already sees that commit. Ticks that
			// fire while the Gateway is not reading coalesce to one (onBackpressureLatest);
			// deltas stay in the bounded buffer above.
			Flux<Mono<LockEvent>> deltas = buffer.asFlux().map(Mono::just);
			Flux<Mono<LockEvent>> heartbeats = Flux.interval(properties.getHeartbeatInterval()).onBackpressureLatest()
					.map(tick -> Mono.fromSupplier(LockFeedService::heartbeat));
			Flux<Mono<LockEvent>> resyncs = Flux.interval(properties.getResyncInterval()).onBackpressureLatest()
					.map(tick -> snapshot());
			return snapshot().concatWith(Flux.merge(1, deltas, heartbeats, resyncs).concatMap(Function.identity(), 1))
					.doFinally(signal -> pump.dispose());
		});
	}

	// Bounded like a unary RPC. A read that cannot finish fails the stream: the
	// Gateway keeps its deny-set (fail closed), reconnects and gets a fresh
	// snapshot, possibly from another replica, rather than coasting on heartbeats
	// with a view this replica can no longer refresh.
	private Mono<LockEvent> snapshot() {
		return hub.snapshotEvent().timeout(mtlsProperties.getRpcTimeout());
	}

	private static void bufferEmit(Sinks.Many<LockEvent> buffer, LockEvent event) {
		if (buffer.tryEmitNext(event).isFailure()) {
			buffer.tryEmitError(new IllegalStateException("lock feed backpressure buffer overflow"));
		}
	}

	private static LockEvent heartbeat() {
		return LockEvent.newBuilder()
				.setHeartbeat(Heartbeat.newBuilder().setSentAtEpochSeconds(Instant.now().getEpochSecond()).build())
				.build();
	}
}
