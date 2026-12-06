package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;

import io.grpc.ManagedChannel;
import io.netty.handler.ssl.SslContext;
import io.sessionlayer.controlplane.authz.SessionLeaseReaper;
import io.sessionlayer.controlplane.authz.SessionLifecycleService;
import io.sessionlayer.controlplane.data.config.DpRule;
import io.sessionlayer.controlplane.data.config.DpRuleRepository;
import io.sessionlayer.controlplane.data.config.SessionLimitPolicy;
import io.sessionlayer.controlplane.data.config.SessionLimitPolicyRepository;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import io.sessionlayer.controlplane.data.runtime.Node;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.data.runtime.SessionLeaseRepository;
import io.sessionlayer.controlplane.data.runtime.SshSession;
import io.sessionlayer.controlplane.data.runtime.SshSessionRepository;
import io.sessionlayer.controlplane.grpc.v1.AuthorizationGrpc;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeRequest;
import io.sessionlayer.controlplane.grpc.v1.Decision;
import io.sessionlayer.controlplane.grpc.v1.NotifySessionEndRequest;
import io.sessionlayer.controlplane.grpc.v1.SessionEndReason;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * A Gateway that crashes sends no NotifySessionEnd: its sessions' leases are
 * never extended again and lapse. The reaper then ends those sessions, records
 * why, and frees their concurrency slots - so a user whose Gateway died is
 * admitted again rather than locked out at the limit.
 */
class AbandonedSessionIT extends AbstractMtlsIT {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
	private static final String SOURCE_IP = "203.0.113.9";
	// Well past the reaper's grace (the 15 min lease-extension window by default).
	private static final Instant LAPSED = Instant.now().minus(Duration.ofHours(2)).truncatedTo(ChronoUnit.MICROS);

	@Autowired
	private NodeRepository nodes;
	@Autowired
	private DpRuleRepository dpRules;
	@Autowired
	private SessionLimitPolicyRepository sessionLimitPolicies;
	@Autowired
	private SshSessionRepository sshSessions;
	@Autowired
	private SessionLeaseRepository sessionLeases;
	@Autowired
	private AuditEventRepository auditEvents;
	@Autowired
	private SessionLeaseReaper reaper;

	@Test
	void aCrashedGatewaysSessionIsEndedAndANewSessionIsAdmittedAtTheLimit() {
		String identity = "crash-" + unique();
		UUID nodeId = seedNode();
		seedAllow(identity);
		seedLimit(identity, 1);
		EnrolledGateway gateway = enroll("gw-crash-" + unique());
		UUID crashed = UUID.randomUUID();
		assertThat(authorize(gateway, identity, nodeId, crashed)).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(authorize(gateway, identity, nodeId, UUID.randomUUID())).as("at the limit")
				.isEqualTo(Decision.DECISION_DENY);

		// The Gateway dies: no NotifySessionEnd, and the lease is never extended again.
		lapseLease(crashed);
		reaper.sweep();

		SshSession ended = sshSessions.findById(crashed).block();
		assertThat(ended.endedAt()).isEqualTo(LAPSED);
		assertThat(ended.endReason()).isEqualTo("abandoned");
		assertThat(sessionLeases.findBySessionId(crashed).block().releasedAt()).isNotNull();
		assertThat(sessionLeases.countLiveByIdentity(identity, Instant.now()).block()).isZero();
		assertThat(sessionEnds(crashed)).singleElement().satisfies(event -> {
			assertThat(event.actor()).isEqualTo(SessionLifecycleService.REAPER_ACTOR);
			assertThat(event.subject()).isEqualTo(identity);
			assertThat(event.outcome()).isEqualTo("success");
			assertThat(event.nodeId()).isEqualTo(nodeId);
			assertThat(event.detail().get("reason").asString()).isEqualTo("abandoned");
			assertThat(event.detail().get("gateway_id").asString()).isEqualTo(gateway.gatewayId().toString());
			assertThat(event.detail().get("lease_released").asString()).isEqualTo("true");
		});

		assertThat(authorize(gateway, identity, nodeId, UUID.randomUUID())).as("admitted at the limit again")
				.isEqualTo(Decision.DECISION_ALLOW);
	}

	@Test
	void aLiveSessionAndOneWhoseLeaseLapsedWithinTheGraceAreLeftRunning() {
		String identity = "alive-" + unique();
		UUID nodeId = seedNode();
		seedAllow(identity);
		EnrolledGateway gateway = enroll("gw-alive-" + unique());
		UUID live = UUID.randomUUID();
		UUID justLapsed = UUID.randomUUID();
		assertThat(authorize(gateway, identity, nodeId, live)).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(authorize(gateway, identity, nodeId, justLapsed)).isEqualTo(Decision.DECISION_ALLOW);
		// Within the grace a Gateway that was only cut off briefly can still extend.
		setLeaseExpiry(justLapsed, Instant.now().minus(Duration.ofMinutes(1)));

		reaper.sweep();

		assertThat(sshSessions.findById(live).block().endedAt()).isNull();
		assertThat(sshSessions.findById(justLapsed).block().endedAt()).isNull();
		assertThat(sessionEnds(live)).isEmpty();
		assertThat(sessionEnds(justLapsed)).isEmpty();
	}

	@Test
	void aLeaselessSessionEndsOnlyOnceItsGrantHasLapsed() {
		SshSession inGrant = leaselessSession(Instant.now().plus(Duration.ofMinutes(30)));
		SshSession pastGrant = leaselessSession(LAPSED);

		reaper.sweep();

		assertThat(sshSessions.findById(inGrant.id()).block().endedAt()).isNull();
		SshSession ended = sshSessions.findById(pastGrant.id()).block();
		assertThat(ended.endedAt()).isEqualTo(LAPSED);
		assertThat(ended.endReason()).isEqualTo("abandoned");
		assertThat(sessionEnds(pastGrant.id())).singleElement()
				.satisfies(event -> assertThat(event.detail().get("lease_released").asString()).isEqualTo("false"));
	}

	@Test
	void aLateSessionEndFromTheGatewayChangesNothing() {
		String identity = "late-" + unique();
		UUID nodeId = seedNode();
		seedAllow(identity);
		EnrolledGateway gateway = enroll("gw-late-" + unique());
		UUID session = UUID.randomUUID();
		assertThat(authorize(gateway, identity, nodeId, session)).isEqualTo(Decision.DECISION_ALLOW);
		lapseLease(session);
		reaper.sweep();
		reaper.sweep();

		boolean released = onChannel(gateway, channel -> AuthorizationGrpc
				.newBlockingStub(channel).notifySessionEnd(NotifySessionEndRequest.newBuilder()
						.setSessionId(session.toString()).setReason(SessionEndReason.SESSION_END_REASON_CLOSED).build())
				.getReleased());

		assertThat(released).isFalse();
		SshSession ended = sshSessions.findById(session).block();
		assertThat(ended.endedAt()).isEqualTo(LAPSED);
		assertThat(ended.endReason()).isEqualTo("abandoned");
		assertThat(sessionEnds(session)).hasSize(1);
	}

	private Decision authorize(EnrolledGateway gateway, String identity, UUID nodeId, UUID sessionId) {
		AuthorizeRequest request = AuthorizeRequest.newBuilder().setIdentity(identity).setNodeId(nodeId.toString())
				.setRequestedPrincipal("deploy").setSourceIp(SOURCE_IP).setSessionId(sessionId.toString()).build();
		return onChannel(gateway, channel -> AuthorizationGrpc.newBlockingStub(channel).authorize(request))
				.getDecision();
	}

	// The session started hours ago and its Gateway last extended the lease to
	// LAPSED before it died.
	private void lapseLease(UUID sessionId) {
		db.sql("UPDATE runtime.ssh_session SET started_at = :at WHERE id = :id")
				.bind("at", LAPSED.minus(Duration.ofHours(1))).bind("id", sessionId).fetch().rowsUpdated().block();
		setLeaseExpiry(sessionId, LAPSED);
	}

	private void setLeaseExpiry(UUID sessionId, Instant expiresAt) {
		db.sql("UPDATE runtime.session_lease SET expires_at = :at WHERE session_id = :id").bind("at", expiresAt)
				.bind("id", sessionId).fetch().rowsUpdated().block();
	}

	private SshSession leaselessSession(Instant grantExpiry) {
		return sshSessions.save(SshSession.create("bg-" + unique(), null, "node-" + unique(), "root", null, null,
				"breakglass", List.of("shell"), null, null, null, null, 0L, grantExpiry,
				grantExpiry.minus(Duration.ofMinutes(30)))).block();
	}

	private List<AuditEvent> sessionEnds(UUID sessionId) {
		return auditEvents.findBySessionId(sessionId).filter(event -> "session.end".equals(event.action()))
				.collectList().block();
	}

	private UUID seedNode() {
		ObjectNode labels = JSON.objectNode().put("env", "prod");
		return nodes.save(Node.create("node-" + unique(), null, labels, "agent", "active", null)).map(Node::id).block();
	}

	private void seedAllow(String identity) {
		ObjectNode identitySelector = JSON.objectNode();
		identitySelector.set("identities", JSON.arrayNode().add(identity));
		ObjectNode labelSelector = JSON.objectNode();
		labelSelector.set("env", JSON.objectNode().put("op", "eq").put("value", "prod"));
		dpRules.save(DpRule.create("rule-" + unique(), identitySelector, labelSelector, null, List.of("deploy"), 3600,
				List.of("shell"), "allow", "api")).block();
	}

	private void seedLimit(String identity, int maxConcurrentSessions) {
		ObjectNode selector = JSON.objectNode();
		selector.set("identities", JSON.arrayNode().add(identity));
		sessionLimitPolicies.save(
				SessionLimitPolicy.create("limit-" + unique(), selector, maxConcurrentSessions, null, null, "api"))
				.block();
	}

	private <T> T onChannel(EnrolledGateway gateway, Function<ManagedChannel, T> call) {
		SslContext ssl = MtlsTestSupport.clientSslContext(caCertificate(), gateway.certificate(),
				gateway.keyPair().getPrivate());
		ManagedChannel channel = MtlsTestSupport.channel(grpcPort(), ssl);
		try {
			return call.apply(channel);
		} finally {
			shutdown(channel);
		}
	}

	private static String unique() {
		return UUID.randomUUID().toString().substring(0, 8);
	}
}
