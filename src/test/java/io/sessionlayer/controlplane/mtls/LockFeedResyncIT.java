package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.ControlplaneApplication;
import io.sessionlayer.controlplane.authz.ExpiredLockPruner;
import io.sessionlayer.controlplane.data.runtime.AccessLock;
import io.sessionlayer.controlplane.data.runtime.AccessLockRepository;
import io.sessionlayer.controlplane.grpc.LockFeedHub;
import io.sessionlayer.controlplane.grpc.v1.LockSnapshot;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Two Control Plane replicas on one database. The test's own context is replica
 * A; replica B is a second, independently started application context. Each
 * replica's lock hub is in-process, so a lock written through A produces no
 * delta on B: it can reach a Gateway streaming from B only through B's periodic
 * database resync.
 */
class LockFeedResyncIT extends AbstractMtlsIT {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
	private static final Duration RESYNC = Duration.ofSeconds(2);
	private static final Duration RETENTION = Duration.ofSeconds(30);
	// Scheduling and a database read on a shared CI runner; the assertion is the
	// resync interval plus this, and a feed without the resync never delivers.
	private static final Duration SLACK = Duration.ofSeconds(3);

	private static ConfigurableApplicationContext replicaB;

	@DynamicPropertySource
	static void resync(DynamicPropertyRegistry registry) {
		resyncProperties().forEach((key, value) -> registry.add(key, () -> value));
	}

	@Autowired
	private AccessLockRepository accessLocks;
	@Autowired
	private LockFeedHub lockFeedHub;
	@Autowired
	private ExpiredLockPruner pruner;

	@AfterAll
	static void stopReplicaB() {
		if (replicaB != null) {
			replicaB.close();
			replicaB = null;
		}
	}

	@Test
	void aLockCreatedOnOneReplicaReachesAGatewayStreamingFromAnother() {
		EnrolledGateway gateway = enroll("gw-replica-" + unique());
		try (LockFeedStream onB = openStream(gateway, replicaBGrpcPort())) {
			onB.awaitSnapshot();

			AccessLock lock = createOnA(identityTarget("cross-replica-" + unique()), null);
			LockSnapshot carrying = onB.awaitSnapshot(s -> LockFeedStream.lockIds(s).contains(id(lock)),
					RESYNC.plus(SLACK));

			assertThat(carrying.getLocksList()).filteredOn(l -> l.getLockId().equals(id(lock))).singleElement()
					.satisfies(l -> assertThat(l.getTarget().getIdentitiesList()).singleElement().asString()
							.startsWith("cross-replica-"));
		}
	}

	@Test
	void aLockReleasedOnOneReplicaLeavesAGatewayStreamingFromAnother() {
		EnrolledGateway gateway = enroll("gw-replica-rm-" + unique());
		AccessLock lock = createOnA(identityTarget("released-" + unique()), null);
		try (LockFeedStream onB = openStream(gateway, replicaBGrpcPort())) {
			assertThat(LockFeedStream.lockIds(onB.awaitSnapshot())).contains(id(lock));

			releaseOnA(lock.id());

			onB.awaitSnapshot(s -> !LockFeedStream.lockIds(s).contains(id(lock)), RESYNC.plus(SLACK));
		}
	}

	@Test
	void aLockThatExpiredBetweenResyncsStillReachesTheOtherReplica() {
		EnrolledGateway gateway = enroll("gw-replica-exp-" + unique());
		try (LockFeedStream onB = openStream(gateway, replicaBGrpcPort())) {
			onB.awaitSnapshot();

			// A one-second lock created and expired between two of B's snapshots: the
			// Gateway applies its own expiry skew, but only to a lock it was sent.
			Instant now = Instant.now();
			AccessLock shortLived = createOnA(identityTarget("short-" + unique()), now.minusSeconds(1));
			AccessLock longGone = createOnA(identityTarget("gone-" + unique()), now.minus(RETENTION).minusSeconds(60));

			LockSnapshot carrying = onB.awaitSnapshot(s -> LockFeedStream.lockIds(s).contains(id(shortLived)),
					RESYNC.plus(SLACK));
			assertThat(LockFeedStream.lockIds(carrying)).doesNotContain(id(longGone));
		}
	}

	@Test
	void aGatewayFailingOverToAnIdleReplicaGetsNoDeltaFromBeforeItConnected() {
		EnrolledGateway gateway = enroll("gw-failover-" + unique());
		int replicaBPort = replicaBGrpcPort();
		AccessLockRepository locksOnB = replicaB.getBean(AccessLockRepository.class);
		LockFeedHub hubOnB = replicaB.getBean(LockFeedHub.class);
		awaitNoStreams(hubOnB);

		// No Gateway streams from B while a lock is created and released through it.
		AccessLock released = locksOnB.save(AccessLock.create(identityTarget("idle-replica-" + unique()), "strict",
				null, null, "replica-test", "tester")).block();
		hubOnB.publishAdded(released);
		locksOnB.deleteById(released.id()).block();
		hubOnB.publishRemoved(released.id());

		// The Gateway was streaming from A, which goes away; it fails over to B.
		try (LockFeedStream onA = openStream(gateway, grpcPort())) {
			onA.awaitSnapshot();
		}
		try (LockFeedStream onB = openStream(gateway, replicaBPort)) {
			assertThat(LockFeedStream.lockIds(onB.awaitSnapshot())).doesNotContain(id(released));
			// A replayed Added would follow the snapshot at once and tear down a session
			// the snapshot allows.
			assertThat(onB.collectLockIds(Duration.ofMillis(1500))).doesNotContain(id(released));
		}
	}

	@Test
	void thePruneDeletesOnlyLocksExpiredPastTheRetentionWindow() {
		Instant now = Instant.now();
		AccessLock longGone = createOnA(identityTarget("prune-gone-" + unique()),
				now.minus(RETENTION).minusSeconds(60));
		AccessLock recentlyExpired = createOnA(identityTarget("prune-recent-" + unique()), now.minusSeconds(1));
		AccessLock live = createOnA(identityTarget("prune-live-" + unique()), now.plusSeconds(600));
		AccessLock permanent = createOnA(identityTarget("prune-permanent-" + unique()), null);

		pruner.prune();

		assertThat(accessLocks.existsById(longGone.id()).block()).isFalse();
		assertThat(accessLocks.existsById(recentlyExpired.id()).block()).isTrue();
		assertThat(accessLocks.existsById(live.id()).block()).isTrue();
		assertThat(accessLocks.existsById(permanent.id()).block()).isTrue();
	}

	/** What the lock-writing paths on replica A do: commit, then publish. */
	private AccessLock createOnA(ObjectNode selector, Instant expiresAt) {
		Integer ttl = expiresAt == null ? null : 1;
		AccessLock saved = accessLocks
				.save(AccessLock.create(selector, "strict", ttl, expiresAt, "replica-test", "tester")).block();
		lockFeedHub.publishAdded(saved);
		return saved;
	}

	private void releaseOnA(UUID id) {
		accessLocks.deleteById(id).block();
		lockFeedHub.publishRemoved(id);
	}

	private static void awaitNoStreams(LockFeedHub hub) {
		long deadline = System.nanoTime() + Duration.ofSeconds(5).toNanos();
		while (hub.currentSubscribers() > 0 && System.nanoTime() < deadline) {
			try {
				Thread.sleep(20);
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				break;
			}
		}
		assertThat(hub.currentSubscribers()).isZero();
	}

	private LockFeedStream openStream(EnrolledGateway gateway, int port) {
		return LockFeedStream.open(port, MtlsTestSupport.clientSslContext(caCertificate(), gateway.certificate(),
				gateway.keyPair().getPrivate()));
	}

	private static synchronized int replicaBGrpcPort() {
		if (replicaB == null) {
			Map<String, Object> properties = new HashMap<>(resyncProperties());
			properties.put("spring.r2dbc.url", String.format("r2dbc:postgresql://%s:%d/%s", POSTGRES.getHost(),
					POSTGRES.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT), POSTGRES.getDatabaseName()));
			properties.put("spring.r2dbc.username", "cp_runtime");
			properties.put("spring.r2dbc.password", "cp_runtime");
			properties.put("spring.flyway.url", POSTGRES.getJdbcUrl());
			properties.put("spring.flyway.user", POSTGRES.getUsername());
			properties.put("spring.flyway.password", POSTGRES.getPassword());
			properties.put("spring.flyway.placeholders.cpRuntimePassword", "cp_runtime");
			properties.put("sessionlayer.ca.local.allow-dev-kek", "true");
			properties.put("sessionlayer.audit.partition-maintenance.enabled", "false");
			properties.put("sessionlayer.mtls.server.port", "0");
			// As command-line arguments: builder properties are only defaults, which
			// application.properties overrides.
			String[] args = properties.entrySet().stream().map(e -> "--" + e.getKey() + "=" + e.getValue())
					.toArray(String[]::new);
			replicaB = new SpringApplicationBuilder(ControlplaneApplication.class).web(WebApplicationType.NONE)
					.run(args);
		}
		return replicaB.getBean(GrpcMtlsServer.class).getPort();
	}

	private static Map<String, String> resyncProperties() {
		return Map.of("sessionlayer.locks.resync-interval", RESYNC.toString(), "sessionlayer.locks.expired-retention",
				RETENTION.toString(), "sessionlayer.locks.heartbeat-interval", "PT1S");
	}

	private static ObjectNode identityTarget(String identity) {
		ObjectNode selector = JSON.objectNode();
		selector.set("identities", JSON.arrayNode().add(identity));
		return selector;
	}

	private static String id(AccessLock lock) {
		return lock.id().toString();
	}

	private static String unique() {
		return UUID.randomUUID().toString().substring(0, 8);
	}
}
