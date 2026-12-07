package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;

import com.google.protobuf.ByteString;
import io.grpc.ManagedChannel;
import io.netty.handler.ssl.SslContext;
import io.sessionlayer.controlplane.breakglass.BreakglassCredentialService;
import io.sessionlayer.controlplane.ca.wire.SshWriter;
import io.sessionlayer.controlplane.data.config.DpRule;
import io.sessionlayer.controlplane.data.config.DpRuleRepository;
import io.sessionlayer.controlplane.data.config.OperatorSettings;
import io.sessionlayer.controlplane.data.config.SessionLimitPolicy;
import io.sessionlayer.controlplane.data.config.SessionLimitPolicyRepository;
import io.sessionlayer.controlplane.data.runtime.Node;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.data.runtime.SshSession;
import io.sessionlayer.controlplane.data.runtime.SshSessionRepository;
import io.sessionlayer.controlplane.grpc.v1.AuthorizationGrpc;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeRequest;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeResponse;
import io.sessionlayer.controlplane.grpc.v1.BreakglassResolution;
import io.sessionlayer.controlplane.grpc.v1.Decision;
import io.sessionlayer.controlplane.grpc.v1.DecisionContext;
import io.sessionlayer.controlplane.grpc.v1.OuterLegAuthGrpc;
import io.sessionlayer.controlplane.grpc.v1.ResolveBreakglassKeyRequest;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

class SessionDurationIdleLimitIT extends AbstractMtlsIT {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
	private static final String SOURCE_IP = "203.0.113.11";

	@Autowired
	private NodeRepository nodes;
	@Autowired
	private DpRuleRepository dpRules;
	@Autowired
	private SshSessionRepository sshSessions;
	@Autowired
	private SessionLimitPolicyRepository sessionLimitPolicies;
	@Autowired
	private BreakglassCredentialService breakglassCredentials;

	// The singleton is shared by every IT in the JVM: start from, and leave behind,
	// the values a fresh install seeds.
	@BeforeEach
	void startFromSeededLimits() {
		resetLimitConfig();
	}

	@AfterEach
	void resetLimitConfig() {
		sessionLimitPolicies.deleteAll().block();
		setOperatorDefaults(OperatorSettings.DEFAULT_MAX_SESSION_SECONDS,
				OperatorSettings.DEFAULT_IDLE_TIMEOUT_SECONDS);
	}

	@Test
	void theMostRestrictivePolicyMaxDurationCapsGrantExpiry() {
		String identity = "dur-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, nodeId, List.of("deploy"), List.of("shell"));
		seedPolicy(identity, null, 300, null);
		seedPolicy(identity, null, 120, null);

		AuthorizeResponse response = authorize(enroll("gw-dur-" + unique()), identity, nodeId, "deploy");
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);

		long now = Instant.now().getEpochSecond();
		long expiry = response.getContext().getGrantExpiryEpochSeconds();
		assertThat(expiry - now).isBetween(90L, 130L); // 120s policy, not the 3600s grant TTL

		assertThat(parseSigned(response).getGrantExpiryEpochSeconds()).isEqualTo(expiry);
		Instant stored = sshSessions.findByIdentity(identity).blockFirst().grantExpiry();
		assertThat(stored.getEpochSecond()).isEqualTo(expiry);
	}

	@Test
	void theOperatorDefaultDurationAppliesWhenNoPolicyMatches() {
		String identity = "dur-default-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, nodeId, List.of("deploy"), List.of("shell"));
		setOperatorDefaults(180, OperatorSettings.DEFAULT_IDLE_TIMEOUT_SECONDS);

		AuthorizeResponse response = authorize(enroll("gw-durdef-" + unique()), identity, nodeId, "deploy");
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		long delta = response.getContext().getGrantExpiryEpochSeconds() - Instant.now().getEpochSecond();
		assertThat(delta).isBetween(150L, 190L);
	}

	@Test
	void aResolvedIdleTimeoutRidesSignedInTheContext() {
		String identity = "idle-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, nodeId, List.of("deploy"), List.of("shell"));
		seedPolicy(identity, null, null, 300);

		AuthorizeResponse response = authorize(enroll("gw-idle-" + unique()), identity, nodeId, "deploy");
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(response.getContext().getIdleTimeoutSeconds()).isEqualTo(300L);
		assertThat(parseSigned(response).getIdleTimeoutSeconds()).isEqualTo(300L);
		long delta = response.getContext().getGrantExpiryEpochSeconds() - Instant.now().getEpochSecond();
		assertThat(delta).isBetween(3500L, 3650L);
	}

	@Test
	void theOperatorDefaultIdleAppliesWhenNoPolicyMatches() {
		String identity = "idle-default-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, nodeId, List.of("deploy"), List.of("shell"));
		setOperatorDefaults(OperatorSettings.DEFAULT_MAX_SESSION_SECONDS, 240);

		AuthorizeResponse response = authorize(enroll("gw-idledef-" + unique()), identity, nodeId, "deploy");
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(parseSigned(response).getIdleTimeoutSeconds()).isEqualTo(240L);
	}

	@Test
	void noIdlePolicyKeepsTheSignedBytesByteIdenticalToPreS25() {
		String identity = "n1-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, nodeId, List.of("deploy"), List.of("shell"));
		setOperatorDefaults(OperatorSettings.DEFAULT_MAX_SESSION_SECONDS, null);

		AuthorizeResponse response = authorize(enroll("gw-n1-" + unique()), identity, nodeId, "deploy");
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);

		DecisionContext signed = parseSigned(response);
		assertThat(signed.getIdleTimeoutSeconds()).isZero();
		// Field 17 is truly ABSENT from the signed bytes (not encoded-as-zero):
		// clearing it changes nothing, so an N-1 Gateway verifies the same bytes it
		// always did.
		assertThat(signed.toBuilder().clearIdleTimeoutSeconds().build().toByteArray())
				.isEqualTo(response.getSignedContext().toByteArray());
	}

	@Test
	void freshInstallDefaultsBoundEverySession() {
		String identity = "fresh-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, nodeId, List.of("deploy"), List.of("shell"));

		AuthorizeResponse response = authorize(enroll("gw-fresh-" + unique()), identity, nodeId, "deploy");
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);

		DecisionContext signed = parseSigned(response);
		assertThat(signed.getIdleTimeoutSeconds()).isEqualTo(900L);
		assertThat(signed.getSessionDeadlineEpochSeconds() - Instant.now().getEpochSecond()).isBetween(28_700L,
				28_810L);
		// The 1 h grant TTL is the re-authorization horizon, inside the 8 h deadline.
		assertThat(signed.getGrantExpiryEpochSeconds()).isLessThan(signed.getSessionDeadlineEpochSeconds());
	}

	// W-40: the deadline is the first allow plus the resolved maximum, stored with
	// the session and signed as field 18.
	@Test
	void theFirstAuthorizeAnchorsTheDeadlineAtSessionStart() {
		String identity = "anchor-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, nodeId, List.of("deploy"), List.of("shell"));
		seedPolicy(identity, null, 300, null);
		UUID sessionId = UUID.randomUUID();

		AuthorizeResponse response = authorize(enroll("gw-anchor-" + unique()), identity, nodeId, "deploy", sessionId);
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);

		DecisionContext signed = parseSigned(response);
		SshSession stored = sshSessions.findById(sessionId).block();
		assertThat(signed.getSessionDeadlineEpochSeconds())
				.isEqualTo(stored.startedAt().plusSeconds(300).getEpochSecond())
				.isEqualTo(stored.sessionDeadline().getEpochSecond())
				.isEqualTo(response.getContext().getSessionDeadlineEpochSeconds());
		assertThat(signed.getGrantExpiryEpochSeconds()).isLessThanOrEqualTo(signed.getSessionDeadlineEpochSeconds());
	}

	// Neither elapsed time nor a policy edit in either direction moves the end of a
	// running session: every re-authorization carries the deadline of the first.
	@Test
	void aReAuthorizeCarriesTheSameDeadlineAfterTimePassesAndPoliciesChange() throws Exception {
		String identity = "reauth-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, nodeId, List.of("deploy"), List.of("shell"));
		seedPolicy(identity, null, 300, null);
		EnrolledGateway gateway = enroll("gw-reauth-" + unique());
		UUID sessionId = UUID.randomUUID();

		long deadline = parseSigned(authorize(gateway, identity, nodeId, "deploy", sessionId))
				.getSessionDeadlineEpochSeconds();
		assertThat(deadline).isPositive();

		Thread.sleep(1_100);
		DecisionContext later = parseSigned(authorize(gateway, identity, nodeId, "deploy", sessionId));
		assertThat(later.getSessionDeadlineEpochSeconds()).isEqualTo(deadline);

		seedPolicy(identity, null, 120, null);
		DecisionContext tightened = parseSigned(authorize(gateway, identity, nodeId, "deploy", sessionId));
		assertThat(tightened.getSessionDeadlineEpochSeconds()).isEqualTo(deadline);

		sessionLimitPolicies.deleteAll().block();
		seedPolicy(identity, null, 7200, null);
		DecisionContext loosened = parseSigned(authorize(gateway, identity, nodeId, "deploy", sessionId));
		assertThat(loosened.getSessionDeadlineEpochSeconds()).isEqualTo(deadline);
		assertThat(loosened.getGrantExpiryEpochSeconds()).isLessThanOrEqualTo(deadline);
		assertThat(sshSessions.findById(sessionId).block().sessionDeadline().getEpochSecond()).isEqualTo(deadline);
	}

	// Late in a session the grant TTL reaches past the deadline; the grant is cut
	// to it rather than outliving the session. The stored deadline is pulled in to
	// stand for the time that has passed.
	@Test
	void aReAuthorizeNearTheDeadlineCapsTheGrantAtIt() {
		String identity = "near-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, nodeId, List.of("deploy"), List.of("shell"));
		EnrolledGateway gateway = enroll("gw-near-" + unique());
		UUID sessionId = UUID.randomUUID();
		assertThat(authorize(gateway, identity, nodeId, "deploy", sessionId).getDecision())
				.isEqualTo(Decision.DECISION_ALLOW);
		Instant close = Instant.now().plusSeconds(20).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
		setStoredDeadline(sessionId, close);

		AuthorizeResponse response = authorize(gateway, identity, nodeId, "deploy", sessionId);

		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		DecisionContext signed = parseSigned(response);
		assertThat(signed.getSessionDeadlineEpochSeconds()).isEqualTo(close.getEpochSecond());
		assertThat(signed.getGrantExpiryEpochSeconds()).isEqualTo(close.getEpochSecond());
		assertThat(sshSessions.findById(sessionId).block().grantExpiry()).isEqualTo(close);
	}

	@Test
	void aReAuthorizeAtOrPastTheDeadlineIsDenied() {
		String identity = "past-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, nodeId, List.of("deploy"), List.of("shell"));
		EnrolledGateway gateway = enroll("gw-past-" + unique());
		UUID sessionId = UUID.randomUUID();
		assertThat(authorize(gateway, identity, nodeId, "deploy", sessionId).getDecision())
				.isEqualTo(Decision.DECISION_ALLOW);
		setStoredDeadline(sessionId, Instant.now().minusSeconds(1));

		AuthorizeResponse response = authorize(gateway, identity, nodeId, "deploy", sessionId);

		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_DENY);
		assertThat(response.getSignedContext().isEmpty()).isTrue();
		Long denials = db
				.sql("SELECT count(*) FROM runtime.audit_event WHERE action = 'authz.decision' AND outcome = 'denied' "
						+ "AND subject = :identity AND session_id = :session "
						+ "AND detail->>'note' = 'session_deadline_passed'")
				.bind("identity", identity).bind("session", sessionId).map(row -> row.get(0, Long.class)).one().block();
		assertThat(denials).isEqualTo(1L);
	}

	// A cleared maximum is no deadline at all: field 18 absent, read as 0.
	@Test
	void noMaximumAnywhereSignsNoDeadline() {
		String identity = "nomax-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, nodeId, List.of("deploy"), List.of("shell"));
		setOperatorDefaults(null, OperatorSettings.DEFAULT_IDLE_TIMEOUT_SECONDS);
		UUID sessionId = UUID.randomUUID();

		AuthorizeResponse response = authorize(enroll("gw-nomax-" + unique()), identity, nodeId, "deploy", sessionId);

		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		DecisionContext signed = parseSigned(response);
		assertThat(signed.getSessionDeadlineEpochSeconds()).isZero();
		assertThat(signed.toBuilder().clearSessionDeadlineEpochSeconds().build().toByteArray())
				.isEqualTo(response.getSignedContext().toByteArray());
		assertThat(sshSessions.findById(sessionId).block().sessionDeadline()).isNull();
	}

	// FR-SESS-3 exempts break-glass from the concurrency cap only: it ignores the
	// per-identity policy but keeps the operator default deadline and idle timeout.
	@Test
	void breakGlassGetsTheOperatorDefaultDeadlineAndIdleTimeout() throws Exception {
		String identity = "bg-deadline-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, nodeId, List.of("root"), List.of("shell"));
		seedPolicy(identity, null, 60, 60);
		setOperatorDefaults(7200, 600);
		byte[] sk = skBlob((byte) 0x67);
		breakglassCredentials.register(sk, identity, List.of("root"), null, null, "admin").block();
		EnrolledGateway gateway = enroll("gw-bgdeadline-" + unique());

		BreakglassResolution resolution = resolveKey(gateway, sk, nodeId);
		AuthorizeResponse response = authorizeBreakglass(gateway, identity, nodeId, resolution.getBreakglassToken());
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);

		DecisionContext signed = parseSigned(response);
		assertThat(signed.getSessionDeadlineEpochSeconds() - Instant.now().getEpochSecond()).isBetween(7100L, 7210L);
		assertThat(signed.getGrantExpiryEpochSeconds()).isLessThanOrEqualTo(signed.getSessionDeadlineEpochSeconds());
		assertThat(signed.getIdleTimeoutSeconds()).isEqualTo(600L);
		assertThat(response.getContext().getIdleTimeoutSeconds()).isEqualTo(600L);
	}

	// The per-identity policy's 60 s duration and idle never reach a break-glass
	// session; with the operator idle default cleared, none is signed at all.
	@Test
	void breakGlassIsExemptFromDurationAndIdlePolicies() throws Exception {
		String identity = "bg-dur-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, nodeId, List.of("root"), List.of("shell"));
		seedPolicy(identity, null, 60, 60);
		setOperatorDefaults(OperatorSettings.DEFAULT_MAX_SESSION_SECONDS, null);
		byte[] sk = skBlob((byte) 0x66);
		breakglassCredentials.register(sk, identity, List.of("root"), null, null, "admin").block();
		EnrolledGateway gateway = enroll("gw-bgdur-" + unique());

		BreakglassResolution resolution = resolveKey(gateway, sk, nodeId);
		assertThat(resolution.getBreakglassToken()).isNotBlank();
		AuthorizeResponse response = authorizeBreakglass(gateway, identity, nodeId, resolution.getBreakglassToken());
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);

		long delta = response.getContext().getGrantExpiryEpochSeconds() - Instant.now().getEpochSecond();
		assertThat(delta).isGreaterThan(3000L); // the break-glass TTL, not the 60s policy
		DecisionContext signed = parseSigned(response);
		assertThat(signed.getIdleTimeoutSeconds()).isZero();
		assertThat(signed.toBuilder().clearIdleTimeoutSeconds().build().toByteArray())
				.isEqualTo(response.getSignedContext().toByteArray());
	}

	private static DecisionContext parseSigned(AuthorizeResponse response) {
		try {
			return DecisionContext.parseFrom(response.getSignedContext());
		} catch (com.google.protobuf.InvalidProtocolBufferException e) {
			throw new AssertionError("unparseable signed context", e);
		}
	}

	private AuthorizeResponse authorize(EnrolledGateway gateway, String identity, UUID nodeId, String principal) {
		return authorize(gateway, identity, nodeId, principal, UUID.randomUUID());
	}

	private AuthorizeResponse authorize(EnrolledGateway gateway, String identity, UUID nodeId, String principal,
			UUID sessionId) {
		AuthorizeRequest request = AuthorizeRequest.newBuilder().setIdentity(identity).setNodeId(nodeId.toString())
				.setRequestedPrincipal(principal).setSourceIp(SOURCE_IP).setSessionId(sessionId.toString()).build();
		return onChannel(gateway, channel -> AuthorizationGrpc.newBlockingStub(channel).authorize(request));
	}

	private void setOperatorDefaults(Integer maxSessionSeconds, Integer idleTimeoutSeconds) {
		var update = db.sql("UPDATE config.operator_settings SET default_max_session_seconds = :max, "
				+ "default_idle_timeout_seconds = :idle WHERE singleton = true");
		update = maxSessionSeconds == null
				? update.bindNull("max", Integer.class)
				: update.bind("max", maxSessionSeconds);
		update = idleTimeoutSeconds == null
				? update.bindNull("idle", Integer.class)
				: update.bind("idle", idleTimeoutSeconds);
		update.fetch().rowsUpdated().block();
	}

	private void setStoredDeadline(UUID sessionId, Instant deadline) {
		db.sql("UPDATE runtime.ssh_session SET session_deadline = :deadline WHERE id = :id").bind("deadline", deadline)
				.bind("id", sessionId).fetch().rowsUpdated().block();
	}

	private AuthorizeResponse authorizeBreakglass(EnrolledGateway gateway, String identity, UUID nodeId, String token) {
		AuthorizeRequest request = AuthorizeRequest.newBuilder().setIdentity(identity).setNodeId(nodeId.toString())
				.setRequestedPrincipal("root").setSourceIp(SOURCE_IP).setSessionId(UUID.randomUUID().toString())
				.setBreakglassToken(token).build();
		return onChannel(gateway, channel -> AuthorizationGrpc.newBlockingStub(channel).authorize(request));
	}

	private BreakglassResolution resolveKey(EnrolledGateway gateway, byte[] sk, UUID nodeId) {
		return onChannel(gateway,
				channel -> OuterLegAuthGrpc.newBlockingStub(channel)
						.resolveBreakglassKey(
								ResolveBreakglassKeyRequest.newBuilder().setSkPublicKeyBlob(ByteString.copyFrom(sk))
										.setSkFlags(0x05).setSourceIp(SOURCE_IP).setNodeId(nodeId.toString()).build())
						.getResolution());
	}

	private <T> T onChannel(EnrolledGateway gateway, java.util.function.Function<ManagedChannel, T> call) {
		SslContext ssl = MtlsTestSupport.clientSslContext(caCertificate(), gateway.certificate(),
				gateway.keyPair().getPrivate());
		ManagedChannel channel = MtlsTestSupport.channel(grpcPort(), ssl);
		try {
			return call.apply(channel);
		} finally {
			shutdown(channel);
		}
	}

	private UUID seedProdNode() {
		ObjectNode labels = JSON.objectNode().put("env", "prod");
		return nodes.save(Node.create("node-" + unique(), null, labels, "agent", "active", null)).map(Node::id).block();
	}

	private void seedAllow(String identity, UUID nodeId, List<String> principals, List<String> capabilities) {
		ObjectNode identitySelector = JSON.objectNode();
		identitySelector.set("identities", JSON.arrayNode().add(identity));
		ObjectNode labelSelector = JSON.objectNode();
		labelSelector.set("env", JSON.objectNode().put("op", "eq").put("value", "prod"));
		dpRules.save(DpRule.create("rule-" + unique(), identitySelector, labelSelector, null, principals, 3600,
				capabilities, "allow", "api")).block();
	}

	private void seedPolicy(String identity, Integer maxConcurrent, Integer maxSeconds, Integer idleSeconds) {
		ObjectNode selector = JSON.objectNode();
		selector.set("identities", JSON.arrayNode().add(identity));
		sessionLimitPolicies.save(
				SessionLimitPolicy.create("limit-" + unique(), selector, maxConcurrent, maxSeconds, idleSeconds, "api"))
				.block();
	}

	private static byte[] skBlob(byte fill) {
		byte[] q = new byte[65];
		q[0] = 0x04;
		for (int i = 1; i < q.length; i++) {
			q[i] = fill;
		}
		return new SshWriter().writeString("sk-ecdsa-sha2-nistp256@openssh.com").writeString("nistp256").writeString(q)
				.writeString("ssh:").toByteArray();
	}

	private static String unique() {
		return UUID.randomUUID().toString().substring(0, 8);
	}
}
