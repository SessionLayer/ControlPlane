package io.sessionlayer.controlplane.mtls;

import io.grpc.ManagedChannel;
import io.grpc.stub.StreamObserver;
import io.netty.handler.ssl.SslContext;
import io.sessionlayer.controlplane.grpc.v1.LockEvent;
import io.sessionlayer.controlplane.grpc.v1.LockFeedGrpc;
import io.sessionlayer.controlplane.grpc.v1.LockSnapshot;
import io.sessionlayer.controlplane.grpc.v1.StreamLocksRequest;
import java.time.Duration;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;

/** A Gateway-side {@code StreamLocks} subscription that queues every event. */
final class LockFeedStream implements AutoCloseable {

	static final Duration TIMEOUT = Duration.ofSeconds(10);

	private final ManagedChannel channel;
	private final BlockingQueue<LockEvent> events = new LinkedBlockingQueue<>();

	private LockFeedStream(ManagedChannel channel) {
		this.channel = channel;
	}

	static LockFeedStream open(int grpcPort, SslContext ssl) {
		LockFeedStream stream = new LockFeedStream(MtlsTestSupport.channel(grpcPort, ssl));
		LockFeedGrpc.newStub(stream.channel).streamLocks(StreamLocksRequest.newBuilder().build(),
				new StreamObserver<>() {
					@Override
					public void onNext(LockEvent event) {
						stream.events.add(event);
					}

					@Override
					public void onError(Throwable error) {
						// Channel shutdown surfaces as CANCELLED; the tests assert on delivered events.
					}

					@Override
					public void onCompleted() {
					}
				});
		return stream;
	}

	LockSnapshot awaitSnapshot() {
		return await(LockEvent::hasSnapshot, TIMEOUT).getSnapshot();
	}

	LockSnapshot awaitSnapshot(Predicate<LockSnapshot> predicate, Duration timeout) {
		return await(e -> e.hasSnapshot() && predicate.test(e.getSnapshot()), timeout).getSnapshot();
	}

	LockEvent awaitHeartbeat() {
		return await(LockEvent::hasHeartbeat, TIMEOUT);
	}

	LockEvent awaitAdded(UUID lockId) {
		return await(e -> e.hasAdded() && e.getAdded().getLockId().equals(lockId.toString()), TIMEOUT);
	}

	LockEvent awaitRemoved(UUID lockId) {
		return await(e -> e.hasRemoved() && e.getRemoved().getLockId().equals(lockId.toString()), TIMEOUT);
	}

	Set<String> collectLockIds(Duration window) {
		Set<String> ids = new HashSet<>();
		long deadline = System.nanoTime() + window.toNanos();
		while (System.nanoTime() < deadline) {
			LockEvent event = poll(Duration.ofMillis(200));
			if (event == null) {
				continue;
			}
			if (event.hasSnapshot()) {
				event.getSnapshot().getLocksList().forEach(lock -> ids.add(lock.getLockId()));
			} else if (event.hasAdded()) {
				ids.add(event.getAdded().getLockId());
			}
		}
		return ids;
	}

	static Set<String> lockIds(LockSnapshot snapshot) {
		Set<String> ids = new HashSet<>();
		snapshot.getLocksList().forEach(lock -> ids.add(lock.getLockId()));
		return ids;
	}

	private LockEvent await(Predicate<LockEvent> predicate, Duration timeout) {
		long deadline = System.nanoTime() + timeout.toNanos();
		while (System.nanoTime() < deadline) {
			LockEvent event = poll(Duration.ofMillis(200));
			if (event != null && predicate.test(event)) {
				return event;
			}
		}
		throw new AssertionError("expected lock event did not arrive within " + timeout);
	}

	private LockEvent poll(Duration timeout) {
		try {
			return events.poll(timeout.toMillis(), TimeUnit.MILLISECONDS);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			return null;
		}
	}

	@Override
	public void close() {
		try {
			channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		}
	}
}
