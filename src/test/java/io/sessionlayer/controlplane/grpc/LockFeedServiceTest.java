package io.sessionlayer.controlplane.grpc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.authz.LockFeedProperties;
import io.sessionlayer.controlplane.data.runtime.AccessLock;
import io.sessionlayer.controlplane.data.runtime.AccessLockRepository;
import io.sessionlayer.controlplane.data.runtime.GatewayIdentityRepository;
import io.sessionlayer.controlplane.groups.GroupLockExpansion;
import io.sessionlayer.controlplane.grpc.v1.Lock;
import io.sessionlayer.controlplane.grpc.v1.LockEvent;
import io.sessionlayer.controlplane.mtls.MtlsProperties;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeoutException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Sinks;
import reactor.test.StepVerifier;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The stream a Gateway holds: the periodic database resync that carries changes
 * made through another replica, and the ordering that keeps a resync from
 * undoing a delta.
 */
class LockFeedServiceTest {

	private static final Duration RESYNC = Duration.ofSeconds(10);
	private static final Duration RPC_TIMEOUT = Duration.ofSeconds(15);

	private final AccessLockRepository locks = mock(AccessLockRepository.class);
	private final LockFeedProperties properties = new LockFeedProperties();
	private LockFeedHub hub;
	private LockFeedService service;

	@BeforeEach
	void setUp() {
		properties.setHeartbeatInterval(Duration.ofHours(1));
		properties.setResyncInterval(RESYNC);
		MtlsProperties mtls = new MtlsProperties();
		mtls.setRpcTimeout(RPC_TIMEOUT);
		hub = new LockFeedHub(locks, properties, IdentityMatching.EMAIL);
		// lockStream() is what is tested here; the per-Gateway group-lock expansion
		// sits after it, in streamLocks(), and is covered by its own tests.
		service = new LockFeedService(hub, properties, mtls, mock(GatewayIdentityRepository.class),
				mock(GroupLockExpansion.class));
	}

	@Test
	void everyStreamIsResentTheDatabaseSetEachResyncInterval() {
		AccessLock first = lock("alice");
		AccessLock madeOnAnotherReplica = lock("bob");
		when(locks.findNotExpiredBefore(any())).thenReturn(Flux.just(first), Flux.just(first, madeOnAnotherReplica),
				Flux.just(first));

		StepVerifier.withVirtualTime(() -> service.lockStream(UUID.randomUUID()))
				.assertNext(event -> assertThat(snapshotIds(event)).containsExactly(id(first)))
				.expectNoEvent(RESYNC.minusSeconds(1)).thenAwait(Duration.ofSeconds(1))
				.assertNext(event -> assertThat(snapshotIds(event)).containsExactlyInAnyOrder(id(first),
						id(madeOnAnotherReplica)))
				.expectNoEvent(RESYNC.minusSeconds(1)).thenAwait(Duration.ofSeconds(1))
				.assertNext(event -> assertThat(snapshotIds(event)).containsExactly(id(first))).thenCancel()
				.verify(Duration.ofSeconds(5));
	}

	@Test
	void aDeltaPublishedDuringAResyncReadIsSentAfterThatSnapshot() {
		AccessLock added = lock("carol");
		Sinks.Many<AccessLock> pendingRead = Sinks.many().unicast().onBackpressureBuffer();
		when(locks.findNotExpiredBefore(any())).thenReturn(Flux.empty(), pendingRead.asFlux());

		// The read started before the lock committed, so its result does not hold
		// it. Sent after the delta, that snapshot would wipe the lock from the
		// Gateway's set until the next resync.
		StepVerifier.withVirtualTime(() -> service.lockStream(UUID.randomUUID()))
				.assertNext(event -> assertThat(snapshotIds(event)).isEmpty()).thenAwait(RESYNC)
				.then(() -> hub.publishAdded(added)).expectNoEvent(Duration.ofSeconds(1))
				.then(pendingRead::tryEmitComplete).assertNext(event -> assertThat(snapshotIds(event)).isEmpty())
				.assertNext(event -> assertThat(event.getAdded().getLockId()).isEqualTo(id(added))).thenCancel()
				.verify(Duration.ofSeconds(5));
	}

	@Test
	void aRemovalPublishedDuringAResyncReadIsSentAfterThatSnapshot() {
		AccessLock released = lock("dave");
		Sinks.Many<AccessLock> pendingRead = Sinks.many().unicast().onBackpressureBuffer();
		when(locks.findNotExpiredBefore(any())).thenReturn(Flux.just(released), pendingRead.asFlux());

		StepVerifier.withVirtualTime(() -> service.lockStream(UUID.randomUUID()))
				.assertNext(event -> assertThat(snapshotIds(event)).containsExactly(id(released))).thenAwait(RESYNC)
				.then(() -> hub.publishRemoved(released.id())).expectNoEvent(Duration.ofSeconds(1)).then(() -> {
					pendingRead.tryEmitNext(released);
					pendingRead.tryEmitComplete();
				}).assertNext(event -> assertThat(snapshotIds(event)).containsExactly(id(released)))
				.assertNext(event -> assertThat(event.getRemoved().getLockId()).isEqualTo(id(released))).thenCancel()
				.verify(Duration.ofSeconds(5));
	}

	@Test
	void aResyncReadThatCannotFinishFailsTheStreamSoTheGatewayReconnects() {
		when(locks.findNotExpiredBefore(any())).thenReturn(Flux.empty(), Flux.never());

		StepVerifier.withVirtualTime(() -> service.lockStream(UUID.randomUUID()))
				.assertNext(event -> assertThat(event.hasSnapshot()).isTrue()).thenAwait(RESYNC)
				.expectNoEvent(RPC_TIMEOUT.minusSeconds(1)).thenAwait(Duration.ofSeconds(1))
				.expectError(TimeoutException.class).verify(Duration.ofSeconds(5));
	}

	@Test
	void aFailedResyncReadFailsTheStream() {
		when(locks.findNotExpiredBefore(any())).thenReturn(Flux.empty(),
				Flux.error(new IllegalStateException("database unavailable")));

		StepVerifier.withVirtualTime(() -> service.lockStream(UUID.randomUUID()))
				.assertNext(event -> assertThat(event.hasSnapshot()).isTrue()).thenAwait(RESYNC)
				.expectError(IllegalStateException.class).verify(Duration.ofSeconds(5));
	}

	@Test
	void deltasEmittedWithNoStreamSubscribedAreNeverReplayedToALaterStream() {
		AccessLock createdThenReleased = lock("erin");
		AccessLock stillHeld = lock("frank");
		// No stream on this replica: the changes are committed and published to nobody.
		hub.publishAdded(createdThenReleased);
		hub.publishRemoved(createdThenReleased.id());
		hub.publishAdded(stillHeld);
		when(locks.findNotExpiredBefore(any())).thenReturn(Flux.just(stillHeld));

		// A Gateway failing over here gets the database's set, then only what
		// happens from now on; a replayed stale Added would tear its sessions down.
		StepVerifier.withVirtualTime(() -> service.lockStream(UUID.randomUUID()))
				.assertNext(event -> assertThat(snapshotIds(event)).containsExactly(id(stillHeld)))
				.expectNoEvent(RESYNC.minusSeconds(1)).thenCancel().verify(Duration.ofSeconds(5));
	}

	@Test
	void theHubDeliversOnlyWhatIsEmittedWhileSubscribed() {
		AccessLock before = lock("gina");
		AccessLock during = lock("hank");
		hub.publishAdded(before);

		StepVerifier.create(hub.liveEvents()).then(() -> hub.publishAdded(during))
				.assertNext(event -> assertThat(event.getAdded().getLockId()).isEqualTo(id(during))).thenCancel()
				.verify(Duration.ofSeconds(5));
	}

	@Test
	void everySubscribedStreamStillGetsEachLiveDelta() {
		AccessLock added = lock("ivan");
		when(locks.findNotExpiredBefore(any())).thenReturn(Flux.empty());

		StepVerifier.create(Flux.merge(service.lockStream(UUID.randomUUID()), service.lockStream(UUID.randomUUID())))
				.expectNextMatches(LockEvent::hasSnapshot).expectNextMatches(LockEvent::hasSnapshot)
				.then(() -> hub.publishAdded(added))
				.assertNext(event -> assertThat(event.getAdded().getLockId()).isEqualTo(id(added)))
				.assertNext(event -> assertThat(event.getAdded().getLockId()).isEqualTo(id(added))).thenCancel()
				.verify(Duration.ofSeconds(5));
	}

	@Test
	void theSnapshotKeepsLocksThatExpiredWithinTheRetentionWindow() {
		properties.setExpiredRetention(Duration.ofSeconds(90));
		when(locks.findNotExpiredBefore(any())).thenReturn(Flux.empty());
		Instant before = Instant.now();

		StepVerifier.create(hub.snapshotEvent()).assertNext(event -> assertThat(event.hasSnapshot()).isTrue())
				.verifyComplete();

		ArgumentCaptor<Instant> cutoff = ArgumentCaptor.forClass(Instant.class);
		verify(locks).findNotExpiredBefore(cutoff.capture());
		assertThat(cutoff.getValue()).isBetween(before.minusSeconds(90), Instant.now().minusSeconds(90));
	}

	@Test
	void theSnapshotReadsTheDatabaseWhenSubscribedNotWhenBuilt() {
		when(locks.findNotExpiredBefore(any())).thenReturn(Flux.empty());

		hub.snapshotEvent();

		verify(locks, never()).findNotExpiredBefore(any());
	}

	private static AccessLock lock(String identity) {
		ObjectNode selector = JsonNodeFactory.instance.objectNode();
		selector.set("identities", JsonNodeFactory.instance.arrayNode().add(identity));
		return new AccessLock(UUID.randomUUID(), selector, "strict", null, null, "incident", "tester", 0L,
				Instant.now(), Instant.now());
	}

	private static String id(AccessLock lock) {
		return lock.id().toString();
	}

	private static List<String> snapshotIds(LockEvent event) {
		assertThat(event.hasSnapshot()).as("expected a snapshot, got %s", event.getEventCase()).isTrue();
		return event.getSnapshot().getLocksList().stream().map(Lock::getLockId).toList();
	}
}
