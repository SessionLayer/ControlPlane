package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;

import com.google.protobuf.ByteString;
import io.grpc.ManagedChannel;
import io.micrometer.core.instrument.MeterRegistry;
import io.netty.handler.ssl.SslContext;
import io.sessionlayer.controlplane.breakglass.BreakglassCredentialService;
import io.sessionlayer.controlplane.breakglass.SkPublicKey;
import io.sessionlayer.controlplane.ca.wire.SshWriter;
import io.sessionlayer.controlplane.data.runtime.AccessLock;
import io.sessionlayer.controlplane.data.runtime.AccessLockRepository;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import io.sessionlayer.controlplane.data.runtime.BreakglassActivation;
import io.sessionlayer.controlplane.data.runtime.BreakglassActivationRepository;
import io.sessionlayer.controlplane.data.runtime.Node;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.data.runtime.SshSession;
import io.sessionlayer.controlplane.data.runtime.SshSessionRepository;
import io.sessionlayer.controlplane.grpc.v1.AccessModel;
import io.sessionlayer.controlplane.grpc.v1.AuthorizationGrpc;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeRequest;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeResponse;
import io.sessionlayer.controlplane.grpc.v1.BreakglassResolution;
import io.sessionlayer.controlplane.grpc.v1.Decision;
import io.sessionlayer.controlplane.grpc.v1.DecisionContext;
import io.sessionlayer.controlplane.grpc.v1.OuterLegAuthGrpc;
import io.sessionlayer.controlplane.grpc.v1.ResolveBreakglassCodeRequest;
import io.sessionlayer.controlplane.grpc.v1.ResolveBreakglassKeyRequest;
import java.security.SecureRandom;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

class BreakglassAuthorizeIT extends AbstractMtlsIT {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
	private static final String SOURCE_IP = "203.0.113.7";

	@Autowired
	private BreakglassCredentialService credentials;
	@Autowired
	private BreakglassActivationRepository activations;
	@Autowired
	private NodeRepository nodes;
	@Autowired
	private SshSessionRepository sshSessions;
	@Autowired
	private AccessLockRepository accessLocks;
	@Autowired
	private AuditEventRepository auditEvents;
	@Autowired
	private MeterRegistry meters;

	@Test
	void keyResolvesThenAuthorizeAllowsWithActivationAndAlert() throws Exception {
		String identity = "bg-op-" + unique();
		byte[] sk = skBlob((byte) 0x31);
		credentials.register(sk, identity, List.of("root"), null, null, "admin").block();
		UUID nodeId = seedNode();
		EnrolledGateway gateway = enroll("gw-bg-" + unique());

		BreakglassResolution resolution = resolveKey(gateway, sk, nodeId);
		assertThat(resolution.getIdentity().getResolved()).isTrue();
		assertThat(resolution.getBreakglassToken()).isNotBlank();

		UUID sessionId = UUID.randomUUID();
		AuthorizeResponse response = authorize(gateway, identity, nodeId, "root", sessionId,
				resolution.getBreakglassToken());
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);

		DecisionContext ctx = DecisionContext.parseFrom(response.getSignedContext());
		assertThat(ctx.getAccessModel()).isEqualTo(AccessModel.ACCESS_MODEL_BREAKGLASS);

		SshSession session = sshSessions.findById(sessionId).block();
		assertThat(session.accessModel()).isEqualTo("breakglass");
		assertThat(session.breakglassActivationId()).isNotNull();

		BreakglassActivation activation = activations.findById(session.breakglassActivationId()).block();
		assertThat(activation.reviewStatus()).isEqualTo("pending");
		assertThat(activation.identity()).isEqualTo(identity);
		assertThat(activation.targetNodeId()).isEqualTo(nodeId);
		assertThat(activation.sourceIp()).isEqualTo(SOURCE_IP);

		List<AuditEvent> alerts = auditEvents.findByActor("system:break-glass").collectList().block();
		assertThat(alerts).anySatisfy(e -> assertThat(e.action()).isEqualTo("breakglass.authenticated"));

		AuthorizeResponse replay = authorize(gateway, identity, nodeId, "root", UUID.randomUUID(),
				resolution.getBreakglassToken());
		assertThat(replay.getDecision()).isEqualTo(Decision.DECISION_DENY);
	}

	@Test
	void anSkEd25519KeyResolvesAndAuthorizes() throws Exception {
		String identity = "bg-ed25519-" + unique();
		byte[] key = new byte[32];
		new SecureRandom().nextBytes(key);
		byte[] sk = new SshWriter().writeString(SkPublicKey.SK_ED25519).writeString(key).writeString("ssh:")
				.toByteArray();
		credentials.register(sk, identity, List.of("root"), null, null, "admin").block();
		UUID nodeId = seedNode();
		EnrolledGateway gateway = enroll("gw-bg-ed-" + unique());

		BreakglassResolution resolution = resolveKey(gateway, sk, nodeId);
		assertThat(resolution.getIdentity().getResolved()).isTrue();
		assertThat(resolution.getIdentity().getIdentity()).isEqualTo(identity);
		assertThat(resolution.getBreakglassToken()).isNotBlank();

		AuthorizeResponse response = authorize(gateway, identity, nodeId, "root", UUID.randomUUID(),
				resolution.getBreakglassToken());
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
	}

	@Test
	void aRegisteredKeySignedWithoutItsPinOrTouchIsRefusedAuditedAndAlertedOn() throws Exception {
		String identity = "bg-unverified-" + unique();
		byte[] sk = randomSkBlob();
		credentials.register(sk, identity, List.of("root"), null, null, "admin").block();
		UUID nodeId = seedNode();
		EnrolledGateway gateway = enroll("gw-bg-uv-" + unique());

		record Case(Integer flags, String reason, String recorded, double alerts) {
		}
		// The last case is a Gateway that does not report the flags: refused, not
		// paged.
		for (Case c : List.of(new Case(0x01, "user_verification_missing", "0x01", 1),
				new Case(0x04, "user_presence_missing", "0x04", 1),
				new Case(null, "flags_not_reported", "absent", 0))) {
			double alertsBefore = unverifiedAlerts();
			long allBefore = resolveRows();
			int rowsBefore = resolveDenials(identity).size();

			BreakglassResolution resolution = resolveKey(gateway, sk, nodeId, c.flags());

			assertThat(resolution.getIdentity().getResolved()).as("flags %s", c.recorded()).isFalse();
			assertThat(resolution.getBreakglassToken()).as("no token, flags %s", c.recorded()).isEmpty();
			assertThat(unverifiedAlerts() - alertsBefore).as("alerts, flags %s", c.recorded()).isEqualTo(c.alerts());
			// Exactly one row, and it is this credential's: no subject-less second row.
			assertThat(resolveRows()).as("rows, flags %s", c.recorded()).isEqualTo(allBefore + 1);
			List<AuditEvent> rows = resolveDenials(identity);
			assertThat(rows).hasSize(rowsBefore + 1);
			AuditEvent row = rows.get(rows.size() - 1);
			assertThat(row.outcome()).isEqualTo("denied");
			assertThat(row.detail().get("reason").asString()).isEqualTo(c.reason());
			assertThat(row.detail().get("sk_flags").asString()).isEqualTo(c.recorded());
			assertThat(row.detail().get("credential_id").asString()).isNotBlank();
		}

		// Positive control: the same key with both flags resolves and mints.
		BreakglassResolution verified = resolveKey(gateway, sk, nodeId, 0x05);
		assertThat(verified.getIdentity().getResolved()).isTrue();
		assertThat(verified.getBreakglassToken()).isNotBlank();
	}

	@Test
	void anUnknownKeyGetsTheAnswerAndTheAuditCostAnUnverifiedRegisteredKeyGets() throws Exception {
		String identity = "bg-known-" + unique();
		byte[] registered = randomSkBlob();
		credentials.register(registered, identity, List.of("root"), null, null, "admin").block();
		byte[] unknown = randomSkBlob();
		UUID nodeId = seedNode();
		EnrolledGateway gateway = enroll("gw-bg-oracle-" + unique());

		long before = resolveRows();
		BreakglassResolution registeredUnverified = resolveKey(gateway, registered, nodeId, 0x01);
		long registeredRows = resolveRows() - before;
		double alertsBefore = unverifiedAlerts();
		before = resolveRows();
		BreakglassResolution unknownUnverified = resolveKey(gateway, unknown, nodeId, 0x01);
		long unknownRows = resolveRows() - before;
		BreakglassResolution unknownVerified = resolveKey(gateway, unknown, nodeId, 0x05);

		// Byte for byte the same answer, and the same single audit insert: neither
		// tells the Gateway, or a client timing it, whether a key is registered.
		assertThat(unknownUnverified).isEqualTo(registeredUnverified);
		assertThat(unknownVerified).isEqualTo(registeredUnverified);
		assertThat(registeredRows).isEqualTo(1);
		assertThat(unknownRows).isEqualTo(registeredRows);
		assertThat(unverifiedAlerts()).as("an unknown key raises no alert").isEqualTo(alertsBefore);
	}

	@Test
	void everyRefusalWritesExactlyOneAuditRow() throws Exception {
		UUID nodeId = seedNode();
		EnrolledGateway gateway = enroll("gw-bg-rows-" + unique());

		// A revoked credential with both flags: credential_unusable, once.
		String identity = "bg-revoked-" + unique();
		byte[] sk = randomSkBlob();
		UUID credentialId = credentials.register(sk, identity, List.of("root"), null, null, "admin").block().id();
		credentials.revoke(credentialId, "admin").block();
		long before = resolveRows();
		assertThat(resolveKey(gateway, sk, nodeId, 0x05).getIdentity().getResolved()).isFalse();
		assertThat(resolveRows()).isEqualTo(before + 1);

		// An offline code scoped to another node: node_scope, once.
		ObjectNode otherNode = JsonNodeFactory.instance.objectNode();
		otherNode.putArray("node_ids").add(UUID.randomUUID().toString());
		String scopedIdentity = "bg-scoped-" + unique();
		var issued = credentials.issueOfflineCodes(scopedIdentity, List.of("root"), otherNode, null, 1, null, "admin");
		String code = issued.block().rawCodes().get(0);
		before = resolveRows();
		assertThat(resolveCode(gateway, code, nodeId).getIdentity().getResolved()).isFalse();
		assertThat(resolveRows()).isEqualTo(before + 1);
	}

	@Test
	void offlineCodeResolvesSingleUse() {
		String identity = "bg-code-" + unique();
		var issued = credentials.issueOfflineCodes(identity, List.of("root"), null, null, 1, null, "admin").block();
		String code = issued.rawCodes().get(0);
		UUID nodeId = seedNode();
		EnrolledGateway gateway = enroll("gw-bgc-" + unique());

		assertThat(resolveCode(gateway, code, nodeId).getIdentity().getResolved()).isTrue();
		assertThat(resolveCode(gateway, code, nodeId).getIdentity().getResolved()).isFalse();
	}

	@Test
	void lockedTargetRefusesBreakglassButActivationStands() throws Exception {
		String identity = "bg-locked-" + unique();
		byte[] sk = skBlob((byte) 0x42);
		credentials.register(sk, identity, List.of("root"), null, null, "admin").block();
		UUID nodeId = seedNode();
		AccessLock lock = accessLocks.save(AccessLock.create(JSON.objectNode().put("node_id", nodeId.toString()),
				"strict", null, null, "incident", "tester")).block();
		EnrolledGateway gateway = enroll("gw-bglock-" + unique());

		BreakglassResolution resolution = resolveKey(gateway, sk, nodeId);
		UUID sessionId = UUID.randomUUID();
		AuthorizeResponse response = authorize(gateway, identity, nodeId, "root", sessionId,
				resolution.getBreakglassToken());
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_DENY);
		assertThat(response.getSessionToken()).isEmpty();

		List<BreakglassActivation> pending = activations.findByReviewStatus("pending").collectList().block();
		assertThat(pending).anySatisfy(a -> {
			assertThat(a.identity()).isEqualTo(identity);
			assertThat(a.targetNodeId()).isEqualTo(nodeId);
		});
		// The deny names the exact lock that refused it.
		assertThat(auditEvents.findByActor(gateway.gatewayId().toString()).collectList().block())
				.filteredOn(e -> "authz.decision".equals(e.action()) && "denied".equals(e.outcome())
						&& identity.equals(e.subject()))
				.singleElement().satisfies(deny -> {
					assertThat(deny.detail().get("reason").stringValue()).isEqualTo("LOCKED");
					assertThat(deny.detail().get("lock_id").stringValue()).isEqualTo(lock.id().toString());
				});
	}

	// A break-glass signature asserts user presence and user verification.
	private BreakglassResolution resolveKey(EnrolledGateway gateway, byte[] sk, UUID nodeId) {
		return resolveKey(gateway, sk, nodeId, 0x05);
	}

	/** {@code skFlags == null}: a Gateway that does not report the flags. */
	private BreakglassResolution resolveKey(EnrolledGateway gateway, byte[] sk, UUID nodeId, Integer skFlags) {
		ResolveBreakglassKeyRequest.Builder request = ResolveBreakglassKeyRequest.newBuilder()
				.setSkPublicKeyBlob(ByteString.copyFrom(sk)).setSourceIp(SOURCE_IP).setNodeId(nodeId.toString());
		if (skFlags != null) {
			request.setSkFlags(skFlags);
		}
		return outerLeg(gateway, stub -> stub.resolveBreakglassKey(request.build()).getResolution());
	}

	private double unverifiedAlerts() {
		return meters.counter("sessionlayer.security.alerts", "kind", "breakglass_unverified").count();
	}

	private long resolveRows() {
		return auditEvents.findByActor("system").filter(e -> "breakglass.resolve".equals(e.action())).count().block();
	}

	private List<AuditEvent> resolveDenials(String subject) {
		return auditEvents.findByActor("system").filter(e -> "breakglass.resolve".equals(e.action()))
				.filter(e -> subject.equals(e.subject())).collectList().block();
	}

	private BreakglassResolution resolveCode(EnrolledGateway gateway, String code, UUID nodeId) {
		return outerLeg(gateway, stub -> stub.resolveBreakglassCode(ResolveBreakglassCodeRequest.newBuilder()
				.setCode(code).setSourceIp(SOURCE_IP).setNodeId(nodeId.toString()).build()).getResolution());
	}

	private <T> T outerLeg(EnrolledGateway gateway,
			java.util.function.Function<OuterLegAuthGrpc.OuterLegAuthBlockingStub, T> call) {
		SslContext ssl = MtlsTestSupport.clientSslContext(caCertificate(), gateway.certificate(),
				gateway.keyPair().getPrivate());
		ManagedChannel channel = MtlsTestSupport.channel(grpcPort(), ssl);
		try {
			return call.apply(OuterLegAuthGrpc.newBlockingStub(channel));
		} finally {
			shutdown(channel);
		}
	}

	private AuthorizeResponse authorize(EnrolledGateway gateway, String identity, UUID nodeId, String principal,
			UUID sessionId, String breakglassToken) {
		SslContext ssl = MtlsTestSupport.clientSslContext(caCertificate(), gateway.certificate(),
				gateway.keyPair().getPrivate());
		ManagedChannel channel = MtlsTestSupport.channel(grpcPort(), ssl);
		try {
			return AuthorizationGrpc.newBlockingStub(channel)
					.authorize(AuthorizeRequest.newBuilder().setIdentity(identity).setNodeId(nodeId.toString())
							.setRequestedPrincipal(principal).setSourceIp(SOURCE_IP).setSessionId(sessionId.toString())
							.setBreakglassToken(breakglassToken).build());
		} finally {
			shutdown(channel);
		}
	}

	private UUID seedNode() {
		ObjectNode labels = JSON.objectNode().put("env", "prod");
		return nodes.save(Node.create("node-" + unique(), null, labels, "agent", "active", null)).map(Node::id).block();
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

	// Fresh key material: a fixed fill byte collides with keys other IT classes
	// register in the same database, so an "unknown" key could be someone's.
	private static byte[] randomSkBlob() {
		byte[] q = new byte[65];
		new SecureRandom().nextBytes(q);
		q[0] = 0x04;
		return new SshWriter().writeString("sk-ecdsa-sha2-nistp256@openssh.com").writeString("nistp256").writeString(q)
				.writeString("ssh:").toByteArray();
	}

	private static String unique() {
		return UUID.randomUUID().toString().substring(0, 8);
	}
}
