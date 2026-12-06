package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;

import io.grpc.ManagedChannel;
import io.grpc.stub.StreamObserver;
import io.netty.handler.ssl.SslContext;
import io.sessionlayer.controlplane.data.runtime.AccessLock;
import io.sessionlayer.controlplane.data.runtime.AccessLockRepository;
import io.sessionlayer.controlplane.grpc.LockFeedHub;
import io.sessionlayer.controlplane.grpc.v1.LockEvent;
import io.sessionlayer.controlplane.grpc.v1.LockFeedGrpc;
import io.sessionlayer.controlplane.grpc.v1.LockSnapshot;
import io.sessionlayer.controlplane.grpc.v1.StreamLocksRequest;
import java.time.Duration;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

class LockFeedIT extends AbstractMtlsIT {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;

	@DynamicPropertySource
	static void fastHeartbeat(DynamicPropertyRegistry registry) {
		registry.add("sessionlayer.locks.heartbeat-interval", () -> "PT0.2S");
	}

	@Autowired
	private AccessLockRepository accessLocks;
	@Autowired
	private LockFeedHub lockFeedHub;

	@Test
	void snapshotThenLiveAddAndRemove() {
		EnrolledGateway gateway = enroll("gw-feed-" + unique());
		try (LockFeedStream stream = openStream(gateway)) {
			assertThat(stream.awaitSnapshot()).isNotNull();

			String identity = "locked-" + unique();
			AccessLock lock = publishLock(identityTarget(identity), "incident-" + unique());
			LockEvent added = stream.awaitAdded(lock.id());
			assertThat(added.getAdded().getTarget().getIdentitiesList()).containsExactly(identity);
			assertThat(added.getAdded().getReason()).startsWith("incident-");

			removeLock(lock.id());
			LockEvent removed = stream.awaitRemoved(lock.id());
			assertThat(removed.getRemoved().getLockId()).isEqualTo(lock.id().toString());
		}
	}

	@Test
	void aLockedCallerGatewayIsRefusedTheLockFeedWithNoSnapshot() throws Exception {
		EnrolledGateway gateway = enroll("gw-feed-locked-" + unique());
		db.sql("UPDATE runtime.gateway_identity SET status = 'locked' WHERE id = :id").bind("id", gateway.gatewayId())
				.fetch().rowsUpdated().block();

		SslContext ssl = MtlsTestSupport.clientSslContext(caCertificate(), gateway.certificate(),
				gateway.keyPair().getPrivate());
		ManagedChannel channel = MtlsTestSupport.channel(grpcPort(), ssl);
		BlockingQueue<LockEvent> events = new LinkedBlockingQueue<>();
		java.util.concurrent.CompletableFuture<Throwable> error = new java.util.concurrent.CompletableFuture<>();
		try {
			LockFeedGrpc.newStub(channel).streamLocks(StreamLocksRequest.newBuilder().build(), new StreamObserver<>() {
				@Override
				public void onNext(LockEvent event) {
					events.add(event);
				}

				@Override
				public void onError(Throwable t) {
					error.complete(t);
				}

				@Override
				public void onCompleted() {
					error.complete(new IllegalStateException("stream completed without an error"));
				}
			});
			Throwable t = error.get(10, TimeUnit.SECONDS);
			assertThat(io.grpc.Status.fromThrowable(t).getCode()).isEqualTo(io.grpc.Status.Code.PERMISSION_DENIED);
			assertThat(events).noneMatch(LockEvent::hasSnapshot);
		} finally {
			channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
		}
	}

	@Test
	void heartbeatsKeepTheStreamAlive() {
		EnrolledGateway gateway = enroll("gw-hb-" + unique());
		try (LockFeedStream stream = openStream(gateway)) {
			stream.awaitSnapshot();
			LockEvent heartbeat = stream.awaitHeartbeat();
			assertThat(heartbeat.getHeartbeat().getSentAtEpochSeconds()).isPositive();
		}
	}

	@Test
	void aReconnectResyncsTheFullCurrentSet() {
		EnrolledGateway gateway = enroll("gw-resync-" + unique());
		try (LockFeedStream first = openStream(gateway)) {
			first.awaitSnapshot();
		}
		AccessLock offline = publishLock(identityTarget("offline-" + unique()), "created-while-disconnected");
		try (LockFeedStream second = openStream(gateway)) {
			LockSnapshot snapshot = second.awaitSnapshot();
			assertThat(LockFeedStream.lockIds(snapshot)).contains(offline.id().toString());
		}
	}

	@Test
	void aLockPushedAfterAllGatewaysDisconnectStillReachesAReconnectedGateway() {
		EnrolledGateway gateway = enroll("gw-blip-" + unique());
		try (LockFeedStream first = openStream(gateway)) {
			first.awaitSnapshot();
			awaitSubscribers(1);
		}
		awaitSubscribers(0); // the window that killed an autoCancel=true hub

		try (LockFeedStream second = openStream(gateway)) {
			second.awaitSnapshot();
			AccessLock afterBlip = publishLock(identityTarget("post-blip-" + unique()), "created-after-blip");
			LockEvent added = second.awaitAdded(afterBlip.id());
			assertThat(added.getAdded().getLockId()).isEqualTo(afterBlip.id().toString());
		}
	}

	@Test
	void aLockCreatedAroundSubscribeTimeIsNeverLost() {
		EnrolledGateway gateway = enroll("gw-race-" + unique());
		try (LockFeedStream stream = openStream(gateway)) {
			AccessLock racing = publishLock(identityTarget("race-" + unique()), "racing-create");
			Set<String> seen = stream.collectLockIds(Duration.ofSeconds(5));
			assertThat(seen).contains(racing.id().toString());
		}
	}

	@Test
	void deltasPublishedWhileNoStreamWasOpenAreNeverReplayed() {
		EnrolledGateway gateway = enroll("gw-noreplay-" + unique());
		awaitSubscribers(0);
		// Committed and released while nothing streamed from this replica, and a
		// delta for a lock that was never stored at all.
		AccessLock released = publishLock(identityTarget("stale-" + unique()), "released-before-connect");
		removeLock(released.id());
		AccessLock neverStored = AccessLock.create(identityTarget("phantom-" + unique()), "strict", null, null,
				"never-stored", "tester");
		lockFeedHub.publishAdded(neverStored);

		try (LockFeedStream stream = openStream(gateway)) {
			assertThat(LockFeedStream.lockIds(stream.awaitSnapshot())).doesNotContain(released.id().toString(),
					neverStored.id().toString());
			// A replayed delta would follow the opening snapshot at once.
			assertThat(stream.collectLockIds(Duration.ofSeconds(2))).doesNotContain(released.id().toString(),
					neverStored.id().toString());
		}
	}

	private AccessLock publishLock(ObjectNode selector, String reason) {
		AccessLock saved = accessLocks.save(AccessLock.create(selector, "strict", null, null, reason, "tester"))
				.block();
		lockFeedHub.publishAdded(saved);
		return saved;
	}

	private void removeLock(UUID id) {
		accessLocks.deleteById(id).block();
		lockFeedHub.publishRemoved(id);
	}

	private void awaitSubscribers(int expected) {
		long deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
		while (System.nanoTime() < deadline && lockFeedHub.currentSubscribers() != expected) {
			try {
				Thread.sleep(20);
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				break;
			}
		}
		assertThat(lockFeedHub.currentSubscribers()).isEqualTo(expected);
	}

	private static ObjectNode identityTarget(String identity) {
		ObjectNode selector = JSON.objectNode();
		selector.set("identities", JSON.arrayNode().add(identity));
		return selector;
	}

	private LockFeedStream openStream(EnrolledGateway gateway) {
		return LockFeedStream.open(grpcPort(), MtlsTestSupport.clientSslContext(caCertificate(), gateway.certificate(),
				gateway.keyPair().getPrivate()));
	}

	private static String unique() {
		return UUID.randomUUID().toString().substring(0, 8);
	}
}
