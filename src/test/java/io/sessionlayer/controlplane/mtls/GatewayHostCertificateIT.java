package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import com.google.protobuf.ByteString;
import io.grpc.ManagedChannel;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.netty.handler.ssl.SslContext;
import io.sessionlayer.controlplane.ca.CaRotationService;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.ca.sign.EcdsaSignatures;
import io.sessionlayer.controlplane.ca.wire.SshReader;
import io.sessionlayer.controlplane.data.config.DpRule;
import io.sessionlayer.controlplane.data.config.DpRuleRepository;
import io.sessionlayer.controlplane.data.config.JitPolicy;
import io.sessionlayer.controlplane.data.config.JitPolicyRepository;
import io.sessionlayer.controlplane.data.runtime.AccessLock;
import io.sessionlayer.controlplane.data.runtime.AccessLockRepository;
import io.sessionlayer.controlplane.data.runtime.JitRequest;
import io.sessionlayer.controlplane.data.runtime.JitRequestRepository;
import io.sessionlayer.controlplane.data.runtime.Node;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.grpc.v1.AccessModel;
import io.sessionlayer.controlplane.grpc.v1.AuthorizationGrpc;
import io.sessionlayer.controlplane.grpc.v1.AuthorizePurpose;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeRequest;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeResponse;
import io.sessionlayer.controlplane.grpc.v1.Decision;
import io.sessionlayer.controlplane.grpc.v1.DecisionContext;
import io.sessionlayer.controlplane.grpc.v1.HostCertSigningGrpc;
import io.sessionlayer.controlplane.grpc.v1.SignGatewayHostCertificateRequest;
import io.sessionlayer.controlplane.grpc.v1.SignGatewayHostCertificateResponse;
import io.sessionlayer.controlplane.jit.JitLifecycleService;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.function.UnaryOperator;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * W-95: {@code SignGatewayHostCertificate} signs the OUTER host certificate a
 * Gateway presents on the ProxyJump path only against a hop decision - an
 * {@code Authorize} with purpose {@code PROXY_JUMP_HOP} - that the same Gateway
 * obtained moments before, once, and only for the node's registered name and
 * the configured aliases of it. A hop decision is a signed context that opens
 * nothing: no session row, no lease, no tokens.
 */
class GatewayHostCertificateIT extends AbstractMtlsIT {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
	private static final String SUFFIX = "ssh.corp.example";
	private static final String SOURCE = "10.70.0.1";

	@Autowired
	private CaRotationService caRotation;
	@Autowired
	private NodeRepository nodes;
	@Autowired
	private DpRuleRepository dpRules;
	@Autowired
	private AccessLockRepository accessLocks;
	@Autowired
	private JitPolicyRepository jitPolicies;
	@Autowired
	private JitLifecycleService jit;
	@Autowired
	private JitRequestRepository jitRequests;

	@DynamicPropertySource
	static void proxyJump(DynamicPropertyRegistry registry) {
		registry.add("sessionlayer.proxy-jump.host-cert-dns-suffixes", () -> SUFFIX);
	}

	@Test
	void anAllowedHopIsASignedHopDecisionThatOpensNothing() throws Exception {
		Fixture fixture = fixture();
		long sessions = count("runtime.ssh_session");
		long leases = count("runtime.session_lease");

		AuthorizeResponse hop = hop(fixture.gateway(), fixture.identity(), fixture.node().name());

		assertThat(hop.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(hop.getSessionToken()).isEmpty();
		assertThat(hop.getRecordingToken()).isEmpty();
		assertThat(hop.hasNodeConnection()).isFalse();
		assertThat(hop.getSignature().isEmpty()).isFalse();
		DecisionContext context = DecisionContext.parseFrom(hop.getSignedContext());
		assertThat(hop.getContext()).isEqualTo(context);
		assertThat(context.getPurpose()).isEqualTo(AuthorizePurpose.AUTHORIZE_PURPOSE_PROXY_JUMP_HOP);
		assertThat(UUID.fromString(context.getHopDecisionId())).isNotNull();
		assertThat(context.getNodeId()).isEqualTo(fixture.node().id().toString());
		assertThat(context.getNodeName()).isEqualTo(fixture.node().name());
		assertThat(context.getGatewayId()).isEqualTo(fixture.gateway().gatewayId().toString());
		assertThat(context.getIdentity()).isEqualTo(fixture.identity());
		assertThat(context.getSourceAddress()).isEqualTo(SOURCE);
		assertThat(context.getGrantExpiryEpochSeconds() - context.getIssuedAtEpochSeconds()).as("the signing window")
				.isBetween(5L, 15L);
		// Nothing a session needs, so a hop decision can never stand in for one.
		assertThat(context.getAllowedLoginsList()).isEmpty();
		assertThat(context.getCapabilitiesList()).isEmpty();
		assertThat(context.getPrincipal()).isEmpty();
		assertThat(context.getSessionId()).isEmpty();
		assertThat(context.getDecisionTtlSeconds()).isZero();
		assertThat(context.getSessionDeadlineEpochSeconds()).isZero();
		assertThat(context.getAccessModel()).isEqualTo(AccessModel.ACCESS_MODEL_UNSPECIFIED);

		assertThat(count("runtime.ssh_session")).as("no session row").isEqualTo(sessions);
		assertThat(count("runtime.session_lease")).as("no concurrency lease").isEqualTo(leases);
		assertThat(db
				.sql("SELECT count(*) FROM runtime.audit_event WHERE action = 'authz.decision'"
						+ " AND outcome = 'success' AND detail->>'purpose' = 'proxy_jump_hop'"
						+ " AND detail->>'hop_decision_id' = :hop")
				.bind("hop", context.getHopDecisionId()).map(row -> row.get(0, Long.class)).one().block())
				.isEqualTo(1L);
	}

	@Test
	void theCertificateNamesTheRegisteredNodeAndTheConfiguredAliasesOnly() throws Exception {
		Fixture fixture = fixture();
		DecisionContext hop = allowedHop(fixture);

		SignGatewayHostCertificateResponse response = sign(fixture.gateway(), hop.getHopDecisionId(), hop.getNodeId(),
				List.of());

		assertThat(response.getCertificateLine()).startsWith("ecdsa-sha2-nistp256-cert-v01@openssh.com");
		HostCert cert = parseHostCert(response.getCertificateBlob().toByteArray());
		assertThat(cert.type()).isEqualTo(2L);
		assertThat(cert.principals()).containsExactly(fixture.node().name(), fixture.node().name() + "." + SUFFIX);
		assertThat(cert.keyId()).isEqualTo("gateway-host:" + fixture.gatewayName());
		List<byte[]> trustedHostCa = caRotation.trustedCaKeys("host").block().stream()
				.map(line -> Base64.getDecoder().decode(line.trim().split("\\s+")[1])).toList();
		assertThat(trustedHostCa).anySatisfy(ca -> assertThat(ca).isEqualTo(cert.caKeyBlob()));
		assertThat(verifyHostSignature(cert.tbs(), cert.signature(), cert.caKeyBlob())).isTrue();
		assertThat(response.getValidAfterEpochSeconds()).isLessThan(Instant.now().getEpochSecond());
		assertThat(response.getValidBeforeEpochSeconds()).isGreaterThan(Instant.now().getEpochSecond());
		assertThat(issuances(fixture.gatewayName(), "success", null)).isEqualTo(1L);
	}

	@Test
	void aReplayedHopDecisionSignsNothing() throws Exception {
		Fixture fixture = fixture();
		DecisionContext hop = allowedHop(fixture);
		sign(fixture.gateway(), hop.getHopDecisionId(), hop.getNodeId(), List.of());

		assertRefused(() -> sign(fixture.gateway(), hop.getHopDecisionId(), hop.getNodeId(), List.of()),
				Status.Code.PERMISSION_DENIED);
		assertThat(issuances(fixture.gatewayName(), "denied", "hop_unknown_or_used")).isEqualTo(1L);
	}

	@Test
	void anotherGatewayCannotUseTheDecision() throws Exception {
		Fixture fixture = fixture();
		DecisionContext hop = allowedHop(fixture);
		String otherName = "gw-hop-other-" + unique();
		EnrolledGateway other = enroll(otherName);

		assertRefused(() -> sign(other, hop.getHopDecisionId(), hop.getNodeId(), List.of()),
				Status.Code.PERMISSION_DENIED);
		assertThat(issuances(otherName, "denied", "hop_other_gateway")).isEqualTo(1L);
		// The first request that names a decision consumes it, so its own Gateway
		// cannot use it after a stranger tried.
		assertRefused(() -> sign(fixture.gateway(), hop.getHopDecisionId(), hop.getNodeId(), List.of()),
				Status.Code.PERMISSION_DENIED);
	}

	@Test
	void aRefusedHopGetsNoCertificate() {
		Fixture fixture = fixture();
		String stranger = "stranger-" + unique() + "@corp.example";

		AuthorizeResponse denied = hop(fixture.gateway(), stranger, fixture.node().name());

		assertThat(denied.getDecision()).isEqualTo(Decision.DECISION_DENY);
		assertThat(denied.hasContext()).isFalse();
		assertThat(denied.getSignedContext().isEmpty()).isTrue();
		assertThat(db.sql("SELECT count(*) FROM runtime.proxy_jump_hop WHERE identity = :identity")
				.bind("identity", stranger).map(row -> row.get(0, Long.class)).one().block()).isZero();
		assertThat(db
				.sql("SELECT count(*) FROM runtime.audit_event WHERE action = 'authz.decision'"
						+ " AND outcome = 'denied' AND subject = :identity AND detail->>'purpose' = 'proxy_jump_hop'")
				.bind("identity", stranger).map(row -> row.get(0, Long.class)).one().block()).isEqualTo(1L);
		assertRefused(
				() -> sign(fixture.gateway(), UUID.randomUUID().toString(), fixture.node().id().toString(), List.of()),
				Status.Code.PERMISSION_DENIED);
	}

	@Test
	void aLockOnTheIdentityOrTheNodeDeniesTheHop() {
		Fixture lockedIdentity = fixture();
		accessLocks.save(AccessLock.create(JSON.objectNode().put("identity", lockedIdentity.identity()), "strict", null,
				null, "incident", "admin")).block();
		assertThat(hop(lockedIdentity.gateway(), lockedIdentity.identity(), lockedIdentity.node().name()).getDecision())
				.isEqualTo(Decision.DECISION_DENY);

		Fixture lockedNode = fixture();
		accessLocks.save(AccessLock.create(JSON.objectNode().put("node_id", lockedNode.node().id().toString()),
				"strict", null, null, "incident", "admin")).block();
		assertThat(hop(lockedNode.gateway(), lockedNode.identity(), lockedNode.node().name()).getDecision())
				.isEqualTo(Decision.DECISION_DENY);
	}

	/**
	 * A hop names no login, so a Lock on any login the identity may use on the node
	 * denies it: the hop would otherwise certify the node for a connect whose every
	 * login is locked. The login is unique to this test, so the lock touches
	 * nothing else in the shared database.
	 */
	@Test
	void aLockOnALoginTheIdentityMayUseDeniesTheHop() {
		String login = "deploy" + unique();
		Fixture fixture = fixture(login);
		assertThat(hop(fixture.gateway(), fixture.identity(), fixture.node().name()).getDecision())
				.as("allowed before the lock").isEqualTo(Decision.DECISION_ALLOW);

		accessLocks.save(
				AccessLock.create(JSON.objectNode().put("principal", login), "strict", null, null, "incident", "admin"))
				.block();

		assertThat(hop(fixture.gateway(), fixture.identity(), fixture.node().name()).getDecision())
				.isEqualTo(Decision.DECISION_DENY);
		assertThat(db
				.sql("SELECT count(*) FROM runtime.audit_event WHERE action = 'authz.decision'"
						+ " AND outcome = 'denied' AND subject = :identity AND detail->>'purpose' = 'proxy_jump_hop'"
						+ " AND detail->>'reason' = 'LOCKED'")
				.bind("identity", fixture.identity()).map(row -> row.get(0, Long.class)).one().block()).isEqualTo(1L);
	}

	@Test
	void anUnregisteredOrQuarantinedNodeIsNeverSigned() {
		Fixture fixture = fixture();
		assertThat(hop(fixture.gateway(), fixture.identity(), "no-such-node-" + unique()).getDecision())
				.isEqualTo(Decision.DECISION_DENY);

		Node quarantined = seedNode(fixture.zone(), "quarantined");
		assertThat(hop(fixture.gateway(), fixture.identity(), quarantined.name()).getDecision())
				.isEqualTo(Decision.DECISION_DENY);
	}

	@Test
	void aNodeQuarantinedAfterItsHopIsNotSigned() throws Exception {
		Fixture fixture = fixture();
		DecisionContext hop = allowedHop(fixture);
		db.sql("UPDATE runtime.node SET status = 'quarantined' WHERE id = :id").bind("id", fixture.node().id()).fetch()
				.rowsUpdated().block();

		assertRefused(() -> sign(fixture.gateway(), hop.getHopDecisionId(), hop.getNodeId(), List.of()),
				Status.Code.PERMISSION_DENIED);
		assertThat(issuances(fixture.gatewayName(), "denied", "node_quarantined")).isEqualTo(1L);
	}

	/**
	 * The Gateway cannot choose a principal: a name it adds - an alias under a
	 * suffix the Control Plane does not list, or any name at all - is refused
	 * before the decision is touched, so the hop still signs its own certificate.
	 */
	@Test
	void aClientChosenAliasIsRefusedAndConsumesNothing() throws Exception {
		Fixture fixture = fixture();
		DecisionContext hop = allowedHop(fixture);

		for (List<String> chosen : List.of(List.of(fixture.node().name() + ".evil.example"),
				List.of(fixture.node().name()))) {
			assertRefused(() -> sign(fixture.gateway(), hop.getHopDecisionId(), hop.getNodeId(), chosen),
					Status.Code.INVALID_ARGUMENT);
		}

		HostCert cert = parseHostCert(sign(fixture.gateway(), hop.getHopDecisionId(), hop.getNodeId(), List.of())
				.getCertificateBlob().toByteArray());
		assertThat(cert.principals()).containsExactly(fixture.node().name(), fixture.node().name() + "." + SUFFIX);
	}

	@Test
	void aDecisionSignsOnlyForItsOwnNodeAndOnlyInsideItsWindow() throws Exception {
		Fixture fixture = fixture();
		DecisionContext forOtherNode = allowedHop(fixture);
		Node other = seedNode(fixture.zone(), "active");
		assertRefused(() -> sign(fixture.gateway(), forOtherNode.getHopDecisionId(), other.id().toString(), List.of()),
				Status.Code.PERMISSION_DENIED);
		assertThat(issuances(fixture.gatewayName(), "denied", "hop_node_mismatch")).isEqualTo(1L);

		DecisionContext expired = allowedHop(fixture);
		db.sql("UPDATE runtime.proxy_jump_hop SET created_at = now() - interval '2 minutes',"
				+ " expires_at = now() - interval '90 seconds' WHERE id = :id")
				.bind("id", UUID.fromString(expired.getHopDecisionId())).fetch().rowsUpdated().block();
		assertRefused(() -> sign(fixture.gateway(), expired.getHopDecisionId(), expired.getNodeId(), List.of()),
				Status.Code.PERMISSION_DENIED);
		assertThat(issuances(fixture.gatewayName(), "denied", "hop_expired")).isEqualTo(1L);
	}

	@Test
	void aMalformedRequestIsRefusedBeforeAnyDecisionIsLookedAt() throws Exception {
		Fixture fixture = fixture();
		DecisionContext hop = allowedHop(fixture);

		assertRefused(() -> sign(fixture.gateway(), "", hop.getNodeId(), List.of()), Status.Code.INVALID_ARGUMENT);
		assertRefused(() -> sign(fixture.gateway(), hop.getHopDecisionId(), "1-1-1-1-1", List.of()),
				Status.Code.INVALID_ARGUMENT);

		assertThat(sign(fixture.gateway(), hop.getHopDecisionId(), hop.getNodeId(), List.of()).getCertificateLine())
				.isNotEmpty();
	}

	/**
	 * A hop decides no login, so one carrying a login, a break-glass token or a pin
	 * is denied - and nothing it carries is consumed.
	 */
	@Test
	void aHopThatCarriesSessionInputsIsDenied() {
		Fixture fixture = fixture();
		for (UnaryOperator<AuthorizeRequest.Builder> extra : List.<UnaryOperator<AuthorizeRequest.Builder>>of(
				b -> b.setRequestedPrincipal("deploy"), b -> b.setBreakglassToken("bg-" + unique()),
				b -> b.setPinToken("pt-" + unique()))) {
			assertThat(authorize(fixture.gateway(), extra.apply(hopRequest(fixture.identity(), fixture.node().name())))
					.getDecision()).isEqualTo(Decision.DECISION_DENY);
		}
	}

	@Test
	void theHopIsHeldToTheOuterCredentialsScope() {
		Fixture fixture = fixture();

		assertThat(authorize(fixture.gateway(),
				hopRequest(fixture.identity(), fixture.node().name()).addCredentialPrincipals("root")).getDecision())
				.isEqualTo(Decision.DECISION_DENY);
		assertThat(authorize(fixture.gateway(),
				hopRequest(fixture.identity(), fixture.node().name()).addCredentialPrincipals("deploy")).getDecision())
				.isEqualTo(Decision.DECISION_ALLOW);
	}

	/**
	 * A usable JIT grant is a login the identity may use, so it allows the hop; the
	 * hop opens nothing, so the grant is not activated.
	 */
	@Test
	void aJitGrantCountsTowardsTheHopWithoutBeingActivated() {
		String zone = unique();
		Node node = seedNode(zone, "active");
		jitPolicies.save(JitPolicy.create("jit-hop-" + unique(), labelSelector("hopzone", zone),
				List.of("shell", "exec"), 1800, JSON.arrayNode(), "api")).block();
		String identity = "jit-hop-" + unique() + "@corp.example";
		JitRequest grant = jit.submit(identity, node.id(), "deploy", List.of("shell"), "hop test").block();
		String state = jitRequests.findById(grant.id()).block().state();
		EnrolledGateway gateway = enroll("gw-hop-jit-" + unique());

		assertThat(hop(gateway, identity, node.name()).getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(jitRequests.findById(grant.id()).block().state()).as("not activated by a hop").isEqualTo(state);
	}

	@Test
	void aLockedGatewayGetsNoHopAndNoCertificate() throws Exception {
		Fixture fixture = fixture();
		DecisionContext hop = allowedHop(fixture);
		db.sql("UPDATE runtime.gateway_identity SET status = 'locked' WHERE id = :id")
				.bind("id", fixture.gateway().gatewayId()).fetch().rowsUpdated().block();

		assertThat(hop(fixture.gateway(), fixture.identity(), fixture.node().name()).getDecision())
				.isEqualTo(Decision.DECISION_DENY);
		assertRefused(() -> sign(fixture.gateway(), hop.getHopDecisionId(), hop.getNodeId(), List.of()),
				Status.Code.PERMISSION_DENIED);
		assertThat(issuances(fixture.gatewayName(), "denied", "inactive")).isEqualTo(1L);
	}

	@Test
	void refusesACallerWithNoClientCertificate() {
		ManagedChannel channel = MtlsTestSupport.channel(grpcPort(),
				MtlsTestSupport.clientSslContext(caCertificate(), null, null));
		try {
			StatusRuntimeException error = catchThrowableOfType(StatusRuntimeException.class,
					() -> HostCertSigningGrpc.newBlockingStub(channel)
							.signGatewayHostCertificate(SignGatewayHostCertificateRequest.newBuilder()
									.setHostPublicKey(ByteString.copyFrom(hostKey()))
									.setHopDecisionId(UUID.randomUUID().toString())
									.setNodeId(UUID.randomUUID().toString()).build()));

			assertThat(error.getStatus().getCode()).isEqualTo(Status.Code.UNAUTHENTICATED);
		} finally {
			shutdown(channel);
		}
	}

	private record Fixture(EnrolledGateway gateway, String gatewayName, String identity, Node node, String zone) {
	}

	/** A fresh Gateway, and an identity allowed {@code deploy} on a fresh node. */
	private Fixture fixture() {
		return fixture("deploy");
	}

	private Fixture fixture(String login) {
		String zone = unique();
		Node node = seedNode(zone, "active");
		String identity = "hop-" + unique() + "@corp.example";
		ObjectNode identitySelector = JSON.objectNode();
		identitySelector.set("identities", JSON.arrayNode().add(identity));
		dpRules.save(DpRule.create("rule-hop-" + unique(), identitySelector, labelSelector("hopzone", zone), null,
				List.of(login), 3600, List.of("shell", "exec"), "allow", "api")).block();
		String gatewayName = "gw-hop-" + unique();
		return new Fixture(enroll(gatewayName), gatewayName, identity, node, zone);
	}

	private Node seedNode(String zone, String status) {
		return nodes.save(
				Node.create("node-" + unique(), null, JSON.objectNode().put("hopzone", zone), "agent", status, null))
				.block();
	}

	private static ObjectNode labelSelector(String label, String value) {
		ObjectNode selector = JSON.objectNode();
		selector.set(label, JSON.objectNode().put("op", "eq").put("value", value));
		return selector;
	}

	private DecisionContext allowedHop(Fixture fixture) throws Exception {
		AuthorizeResponse response = hop(fixture.gateway(), fixture.identity(), fixture.node().name());
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		return DecisionContext.parseFrom(response.getSignedContext());
	}

	private static AuthorizeRequest.Builder hopRequest(String identity, String nodeName) {
		return AuthorizeRequest.newBuilder().setPurpose(AuthorizePurpose.AUTHORIZE_PURPOSE_PROXY_JUMP_HOP)
				.setIdentity(identity).setNodeName(nodeName).setSourceIp(SOURCE);
	}

	private AuthorizeResponse hop(EnrolledGateway gateway, String identity, String nodeName) {
		return authorize(gateway, hopRequest(identity, nodeName));
	}

	private AuthorizeResponse authorize(EnrolledGateway gateway, AuthorizeRequest.Builder request) {
		ManagedChannel channel = channel(gateway);
		try {
			return AuthorizationGrpc.newBlockingStub(channel).authorize(request.build());
		} finally {
			shutdown(channel);
		}
	}

	private SignGatewayHostCertificateResponse sign(EnrolledGateway gateway, String hopDecisionId, String nodeId,
			List<String> principals) {
		ManagedChannel channel = channel(gateway);
		try {
			return HostCertSigningGrpc.newBlockingStub(channel)
					.signGatewayHostCertificate(SignGatewayHostCertificateRequest.newBuilder()
							.setHostPublicKey(ByteString.copyFrom(hostKey())).setHopDecisionId(hopDecisionId)
							.setNodeId(nodeId).addAllHostPrincipals(principals).build());
		} finally {
			shutdown(channel);
		}
	}

	private ManagedChannel channel(EnrolledGateway gateway) {
		SslContext ssl = MtlsTestSupport.clientSslContext(caCertificate(), gateway.certificate(),
				gateway.keyPair().getPrivate());
		return MtlsTestSupport.channel(grpcPort(), ssl);
	}

	private static byte[] hostKey() {
		KeyPair hostKey = MtlsTestSupport.generateEcKeyPair();
		return MtlsTestSupport.opensshPublicKeyBlob((ECPublicKey) hostKey.getPublic());
	}

	private static void assertRefused(Runnable call, Status.Code code) {
		StatusRuntimeException error = catchThrowableOfType(StatusRuntimeException.class, call::run);
		assertThat(error).as("refused").isNotNull();
		assertThat(error.getStatus().getCode()).isEqualTo(code);
	}

	private long count(String table) {
		return db.sql("SELECT count(*) FROM " + table).map(row -> row.get(0, Long.class)).one().block();
	}

	private Long issuances(String gatewayName, String outcome, String reason) {
		return db
				.sql("SELECT count(*) FROM runtime.audit_event WHERE action = 'gateway.host_cert.sign'"
						+ " AND outcome = :outcome AND actor = :actor"
						+ (reason == null ? "" : " AND detail->>'reason' = :reason"))
				.bind("outcome", outcome).bind("actor", gatewayName)
				.bindValues(reason == null ? java.util.Map.of() : java.util.Map.of("reason", reason))
				.map(row -> row.get(0, Long.class)).one().block();
	}

	private record HostCert(long type, String keyId, List<String> principals, byte[] caKeyBlob, byte[] tbs,
			byte[] signature) {
	}

	private static HostCert parseHostCert(byte[] blob) {
		SshReader reader = new SshReader(blob);
		reader.readStringUtf8(); // cert-type name
		reader.readString(); // nonce
		reader.readString(); // curve
		reader.readString(); // Q
		reader.readUint64(); // serial
		long type = reader.readUint32();
		String keyId = reader.readStringUtf8();
		byte[] principalsField = reader.readString();
		reader.readUint64(); // valid after
		reader.readUint64(); // valid before
		reader.readString(); // critical options
		reader.readString(); // extensions
		reader.readString(); // reserved
		byte[] caKeyBlob = reader.readString();
		int tbsLength = reader.position();
		byte[] signature = reader.readString();
		List<String> principals = new ArrayList<>();
		SshReader principalReader = new SshReader(principalsField);
		while (principalReader.hasRemaining()) {
			principals.add(principalReader.readStringUtf8());
		}
		return new HostCert(type, keyId, principals, caKeyBlob, java.util.Arrays.copyOfRange(blob, 0, tbsLength),
				signature);
	}

	private static boolean verifyHostSignature(byte[] tbs, byte[] signatureField, byte[] caKeyBlob) throws Exception {
		ECPublicKey caKey = SshEcdsaPublicKeys.parse(caKeyBlob);
		SshReader signature = new SshReader(signatureField);
		signature.readStringUtf8(); // signature algorithm
		SshReader inner = new SshReader(signature.readString());
		BigInteger r = inner.readMpint();
		BigInteger s = inner.readMpint();
		Signature verifier = Signature.getInstance("SHA256withECDSA");
		verifier.initVerify(caKey);
		verifier.update(tbs);
		return verifier.verify(EcdsaSignatures.toDer(new EcdsaSignatures.RS(r, s)));
	}

	private static String unique() {
		return UUID.randomUUID().toString().substring(0, 8);
	}
}
