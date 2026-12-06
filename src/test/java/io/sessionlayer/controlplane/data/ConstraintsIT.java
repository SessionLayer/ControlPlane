package io.sessionlayer.controlplane.data;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.data.config.CapabilityDef;
import io.sessionlayer.controlplane.data.config.CapabilityDefRepository;
import io.sessionlayer.controlplane.data.config.DpRule;
import io.sessionlayer.controlplane.data.config.DpRuleRepository;
import io.sessionlayer.controlplane.data.config.JitPolicy;
import io.sessionlayer.controlplane.data.config.JitPolicyRepository;
import io.sessionlayer.controlplane.data.config.ServiceAccount;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.data.runtime.AgentIdentity;
import io.sessionlayer.controlplane.data.runtime.AgentIdentityRepository;
import io.sessionlayer.controlplane.data.runtime.GatewayIdentity;
import io.sessionlayer.controlplane.data.runtime.GatewayIdentityRepository;
import io.sessionlayer.controlplane.data.runtime.Node;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.data.runtime.Pin;
import io.sessionlayer.controlplane.data.runtime.PinRepository;
import io.sessionlayer.controlplane.data.runtime.RecordingRef;
import io.sessionlayer.controlplane.data.runtime.RecordingRefRepository;
import io.sessionlayer.controlplane.data.runtime.ServiceAccountCredential;
import io.sessionlayer.controlplane.data.runtime.ServiceAccountCredentialRepository;
import io.sessionlayer.controlplane.data.runtime.SshSession;
import io.sessionlayer.controlplane.data.runtime.SshSessionRepository;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import reactor.test.StepVerifier;
import tools.jackson.databind.ObjectMapper;

class ConstraintsIT extends AbstractDataIT {

	@Autowired
	private CapabilityDefRepository capabilityDefs;

	@Autowired
	private DpRuleRepository dpRules;

	@Autowired
	private CaConfigRepository caConfigs;

	@Autowired
	private JitPolicyRepository jitPolicies;

	@Autowired
	private NodeRepository nodes;

	@Autowired
	private AgentIdentityRepository agentIdentities;

	@Autowired
	private PinRepository pins;

	@Autowired
	private SshSessionRepository sessions;

	@Autowired
	private RecordingRefRepository recordings;

	@Autowired
	private ObjectMapper objectMapper;

	@Autowired
	private ServiceAccountRepository serviceAccounts;

	@Autowired
	private ServiceAccountCredentialRepository credentials;

	@Autowired
	private GatewayIdentityRepository gatewayIdentities;

	private static final String KID = "0123456789abcdef".repeat(4);

	private static void expectCheck(reactor.core.publisher.Mono<?> save, String constraint) {
		StepVerifier.create(save)
				.verifyErrorSatisfies(error -> assertThat(error)
						.isInstanceOfAny(DataIntegrityViolationException.class,
								io.r2dbc.spi.R2dbcDataIntegrityViolationException.class)
						.hasMessageContaining(constraint));
	}

	private void expectRejected(reactor.core.publisher.Mono<?> save) {
		StepVerifier.create(save).verifyError(DataIntegrityViolationException.class);
	}

	@Test
	void badOriginRejected() {
		expectRejected(capabilityDefs.save(CapabilityDef.create("exec", "x", "not-a-valid-origin")));
	}

	@Test
	void badEffectRejected() {
		expectRejected(dpRules.save(DpRule.create("bad-effect", obj(), obj(), null, List.of("deploy"), 300,
				List.of("shell"), "maybe", "api")));
	}

	@Test
	void capabilityNotInEnumRejected() {
		expectRejected(dpRules.save(DpRule.create("bad-cap", obj(), obj(), null, List.of("deploy"), 300,
				List.of("teleport"), "allow", "api")));
	}

	@Test
	void nonPositiveTtlRejected() {
		expectRejected(dpRules.save(
				DpRule.create("bad-ttl", obj(), obj(), null, List.of("deploy"), 0, List.of("shell"), "allow", "api")));
	}

	@Test
	void badCaAlgorithmRejected() {
		expectRejected(caConfigs.save(CaConfig.create("bad-algo", "host", "local", "ref", "rot13", "active", "api")));
	}

	@ParameterizedTest
	@ValueSource(strings = {"ed25519", "rsa-2048", "rsa-4096"})
	void caAlgorithmsNoBackendSignsAreRejected(String algorithm) {
		expectCheck(
				caConfigs.save(
						CaConfig.create("legacy-" + algorithm, "host", "local", "ref", algorithm, "incoming", "api")),
				"ca_config_algorithm_check");
	}

	@Test
	void rsaRecordingKeySealAlgorithmRejected() {
		expectCheck(
				ownerClient().sql("INSERT INTO config.operator_settings (id, recording_key_seal_algorithm)"
						+ " VALUES (gen_random_uuid(), 'rsa_oaep_sha256')").then(),
				"operator_settings_recording_key_seal_algorithm_check");
	}

	@Test
	void mtlsServiceAccountAuthMethodAndCredentialTypeRejected() {
		expectCheck(serviceAccounts.save(ServiceAccount.create("svc-mtls", null, "mtls", null, "api")),
				"service_account_auth_method_check");
		var sa = serviceAccounts.save(ServiceAccount.create("svc-key", null, "private_key_jwt", null, "api")).block();
		expectCheck(credentials.save(
				ServiceAccountCredential.create(sa.id(), sa.name(), "mtls", "mtls:fp", "fp", Instant.now(), null)),
				"service_account_credential_credential_type_check");
	}

	@Test
	void aPrivateKeyJwtCredentialStoresAPublicKeyNotAReference() {
		var sa = serviceAccounts.save(ServiceAccount.create("svc-jwks", null, "private_key_jwt", null, "api")).block();
		expectCheck(
				credentials.save(ServiceAccountCredential.create(sa.id(), sa.name(), "private_key_jwt",
						"jwks:https://keys.example/jwks", null, Instant.now(), null)),
				"service_account_credential_public_key_check");
	}

	@ParameterizedTest
	@ValueSource(strings = {"oidc", "mtls"})
	void gatewaysEnrollOnlyWithATokenJoinMethod(String joinMethod) {
		expectCheck(
				gatewayIdentities.save(
						GatewayIdentity.create("gw-" + joinMethod, "ref", null, 0, joinMethod, "active", null, null)),
				"gateway_identity_join_method_check");
	}

	@Test
	void badCaBackendRejected() {
		expectRejected(
				caConfigs.save(CaConfig.create("bad-backend", "user", "sqlite", "ref", "ecdsa-p256", "active", "api")));
	}

	@Test
	void privateKeyMaterialInReferenceRejected() {
		expectRejected(caConfigs.save(CaConfig.create("pem-ca", "session", "local",
				"-----BEGIN PRIVATE KEY-----\nMIIB...\n-----END PRIVATE KEY-----", "ecdsa-p256", "incoming", "api")));
	}

	@Test
	void agentlessNodeWithoutAddressRejected() {
		expectRejected(nodes.save(Node.create("agentless-noaddr", null, obj(), "agentless", "pending", null)));
	}

	@Test
	void approvalChainLongerThanThreeRejected() {
		var chain = objectMapper.readTree("[{\"kind\":\"email\",\"value\":\"a\"},{\"kind\":\"email\",\"value\":\"b\"},"
				+ "{\"kind\":\"email\",\"value\":\"c\"},{\"kind\":\"email\",\"value\":\"d\"}]");
		expectRejected(jitPolicies.save(JitPolicy.create("too-long", obj(), List.of(), 300, chain, "api")));
	}

	@Test
	void nonObjectSelectorRejected() {
		var arrayNode = objectMapper.readTree("[1,2,3]");
		expectRejected(dpRules.save(DpRule.create("arr-sel", arrayNode, obj(), null, List.of("deploy"), 300,
				List.of("shell"), "allow", "api")));
	}

	@Test
	void malformedCidrRejected() {
		expectRejected(pins.save(Pin.create("SHA256:x", "id", "999.999.0.0/8", List.of("deploy"),
				Instant.now().plus(1, ChronoUnit.HOURS))));
	}

	@Test
	void recordingRefIsOneToOne() {
		var node = nodes.save(Node.create("node-1to1", null, obj(), "agent", "active", null)).block();
		var session = sessions.save(SshSession.create("u", node.id(), node.name(), "deploy", null, null, "standing",
				List.of("shell"), null, null, null, null, 1L, null, Instant.now())).block();
		recordings.save(RecordingRef.create(session.id(), "k1", "ref1", null, null, null)).block();
		expectRejected(recordings.save(RecordingRef.create(session.id(), "k2", "ref2", null, null, null)));
	}

	@Test
	void recordingProvenanceIsWriteOnce() {
		var node = nodes.save(Node.create("node-woproven", null, obj(), "agent", "active", null)).block();
		var session = sessions.save(SshSession.create("u", node.id(), node.name(), "deploy", null, null, "standing",
				List.of("shell"), null, null, null, null, 1L, null, Instant.now())).block();
		var rec = recordings.save(RecordingRef.create(session.id(), "k1", "kms://ref1", null, null, null)).block();
		var tampered = new RecordingRef(rec.id(), rec.sessionId(), "k2-tampered", rec.encryptionKeyRef(),
				rec.hashChainHead(), rec.wormMode(), rec.sizeBytes(), rec.retentionUntil(), rec.legalHold(),
				rec.status(), rec.format(), rec.contentDigest(), rec.objectVersionId(), rec.prunedAt(),
				rec.deleteMode(), rec.deletedBy(), rec.legalHoldReason(), rec.kid(), rec.containerFormat(),
				rec.version(), rec.createdAt(), rec.updatedAt());
		expectRejected(recordings.save(tampered));
	}

	@Test
	void recordingKidAndContainerFormatAreWriteOnce() {
		var rec = recordings.save(RecordingRef.begin(io.sessionlayer.controlplane.data.Uuids.v7(),
				newSession("node-wokid").id(), "k1", "kms://ref1", "governance", null, KID)).block();
		expectRejected(recordings.save(new RecordingRef(rec.id(), rec.sessionId(), rec.objectKey(),
				rec.encryptionKeyRef(), rec.hashChainHead(), rec.wormMode(), rec.sizeBytes(), rec.retentionUntil(),
				rec.legalHold(), rec.status(), rec.format(), rec.contentDigest(), rec.objectVersionId(), rec.prunedAt(),
				rec.deleteMode(), rec.deletedBy(), rec.legalHoldReason(), "f".repeat(64), rec.containerFormat(),
				rec.version(), rec.createdAt(), rec.updatedAt())));
	}

	@Test
	void malformedRecordingKidRejected() {
		expectRejected(recordings.save(RecordingRef.begin(io.sessionlayer.controlplane.data.Uuids.v7(),
				newSession("node-badkid").id(), "k1", "kms://ref1", "governance", null, "SHA256:not-hex")));
	}

	/**
	 * Readers anchor authenticity on the finalize values, so a terminal recording
	 * keeps them: a later write that changes any of them, even from NULL, is
	 * refused, while unrelated columns (here a legal hold) still move.
	 */
	@Test
	void finalizeAnchorsAreImmutableOnceTheRecordingIsTerminal() {
		var begun = recordings.save(RecordingRef.begin(io.sessionlayer.controlplane.data.Uuids.v7(),
				newSession("node-wofinal").id(), "k1", "kms://ref1", "governance", null, KID)).block();
		var done = recordings
				.save(begun.finalized("sha256:" + "a".repeat(64), "sha256:" + "b".repeat(64), null, 4096L, "finalized"))
				.block();

		expectRejected(recordings.save(finalizedCopy(done, "truncated", done.sizeBytes(), done.objectVersionId())));
		expectRejected(recordings.save(finalizedCopy(done, done.status(), 1L, done.objectVersionId())));
		expectRejected(recordings.save(finalizedCopy(done, done.status(), done.sizeBytes(), "late-version")));

		// A failed capture finalizes with no anchors; it cannot acquire them later.
		var failed = recordings
				.save(RecordingRef.begin(io.sessionlayer.controlplane.data.Uuids.v7(), newSession("node-wofailed").id(),
						"k1", "kms://ref1", "governance", null, KID).finalized(null, null, null, null, "failed"))
				.block();
		expectRejected(recordings.save(failed.finalized("sha256:" + "c".repeat(64), "sha256:" + "d".repeat(64),
				"late-version", 10L, "failed")));

		var held = recordings.save(done.withLegalHold(true, "case 42")).block();
		assertThat(held.legalHold()).isTrue();
		assertThat(held.status()).isEqualTo("finalized");
	}

	private SshSession newSession(String nodeName) {
		var node = nodes.save(Node.create(nodeName, null, obj(), "agent", "active", null)).block();
		return sessions.save(SshSession.create("u", node.id(), node.name(), "deploy", null, null, "standing",
				List.of("shell"), null, null, null, null, 1L, null, Instant.now())).block();
	}

	private static RecordingRef finalizedCopy(RecordingRef rec, String status, Long sizeBytes, String objectVersionId) {
		return new RecordingRef(rec.id(), rec.sessionId(), rec.objectKey(), rec.encryptionKeyRef(), rec.hashChainHead(),
				rec.wormMode(), sizeBytes, rec.retentionUntil(), rec.legalHold(), status, rec.format(),
				rec.contentDigest(), objectVersionId, rec.prunedAt(), rec.deleteMode(), rec.deletedBy(),
				rec.legalHoldReason(), rec.kid(), rec.containerFormat(), rec.version(), rec.createdAt(),
				rec.updatedAt());
	}

	@Test
	void sessionDeleteBlockedWhileRecordingExists() {
		var node = nodes.save(Node.create("node-restrict", null, obj(), "agent", "active", null)).block();
		var session = sessions.save(SshSession.create("u", node.id(), node.name(), "deploy", null, null, "standing",
				List.of("shell"), null, null, null, null, 1L, null, Instant.now())).block();
		recordings.save(RecordingRef.create(session.id(), "k1", "kms://ref1", null, null, null)).block();
		expectRejected(sessions.deleteById(session.id()));
	}

	@Test
	void onlyOneActiveAgentIdentityPerNode() {
		var node = nodes.save(Node.create("node-active", null, obj(), "agent", "active", null)).block();
		agentIdentities.save(AgentIdentity.create(node.id(), "ref1", null, 0, "token", "active", null, null)).block();
		expectRejected(
				agentIdentities.save(AgentIdentity.create(node.id(), "ref2", null, 0, "token", "active", null, null)));
	}

	@Test
	void revokedSecondIdentityAllowed() {
		var node = nodes.save(Node.create("node-revoked", null, obj(), "agent", "active", null)).block();
		agentIdentities.save(AgentIdentity.create(node.id(), "ref1", null, 0, "token", "active", null, null)).block();
		var revoked = agentIdentities
				.save(AgentIdentity.create(node.id(), "ref2", null, 0, "token", "revoked", null, null)).block();
		assertThat(revoked).isNotNull();
	}

	private tools.jackson.databind.JsonNode obj() {
		return objectMapper.readTree("{}");
	}
}
