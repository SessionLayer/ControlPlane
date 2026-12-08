package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import com.google.protobuf.ByteString;
import io.grpc.ManagedChannel;
import io.netty.handler.ssl.SslContext;
import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.CaRotationService;
import io.sessionlayer.controlplane.ca.CaSignerService;
import io.sessionlayer.controlplane.ca.cert.CertType;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.ca.sign.EcdsaSignatures;
import io.sessionlayer.controlplane.ca.wire.SshWriter;
import io.sessionlayer.controlplane.configapi.CaConfigService;
import io.sessionlayer.controlplane.configapi.CaRotationStepService;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.grpc.v1.OuterLegAuthGrpc;
import io.sessionlayer.controlplane.grpc.v1.ResolveUserCertRequest;
import io.sessionlayer.controlplane.grpc.v1.ResolvedIdentity;
import io.sessionlayer.controlplane.web.ApiProblemException;
import io.sessionlayer.controlplane.web.ApiProblemType;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * W-42: the user CA moved onto an external CA that the Control Plane only
 * trusts. A certificate the external key signed - including one certifying a
 * security key ({@code sk-ssh-ed25519}) - resolves through the real
 * {@code OuterLegAuth.ResolveUserCert} path, its key id mapped through the
 * external pattern and held to the identity rules; the session and host CAs can
 * never be external, and the Control Plane never signs with one.
 */
class ExternalUserCaIT extends AbstractMtlsIT {

	private static final String ACTOR = "svc-external-ca-it";
	private static final SecureRandom RANDOM = new SecureRandom();

	@Autowired
	private CaConfigService caConfigService;
	@Autowired
	private CaRotationStepService rotationSteps;
	@Autowired
	private CaConfigRepository caConfigs;
	@Autowired
	private CaRotationService caRotation;
	@Autowired
	private CaSignerService caSigner;

	@DynamicPropertySource
	static void externalCa(DynamicPropertyRegistry registry) {
		// A pattern that admits anything after the prefix, so the identity rules, not
		// the pattern, are what refuse a service-account or look-alike capture.
		registry.add("sessionlayer.ca.external.user-cert.key-id-pattern", () -> "^cert-(.+)$");
	}

	/**
	 * The user CA goes back to a local key and the external one drains out of
	 * trust: the Postgres container is shared with every other mTLS integration
	 * test.
	 */
	@AfterEach
	@Timeout(value = 2, unit = TimeUnit.MINUTES, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
	void restoreTheLocalUserCa() {
		CaConfig pending = caConfigs.findByCaKindAndRotationState("user", "incoming").block();
		if (pending != null) {
			caConfigService.delete(pending.id(), ACTOR).block();
		}
		CaConfig active = caConfigs.findByCaKindAndRotationState("user", "active").block();
		if (active != null && !"local".equals(active.backend())) {
			CaConfig incoming = caConfigService
					.rotate(active.id(), ACTOR, "local", "local:restore-" + UUID.randomUUID(), "ecdsa-p256").block();
			rotationSteps.promote(incoming.id(), ACTOR).block();
		}
		caConfigs.findByCaKind("user").filter(ca -> "outgoing".equals(ca.rotationState())).concatMap(caRotation::drain)
				.blockLast();
	}

	@Test
	void certificatesTheExternalCaSignedResolveIncludingASecurityKeyCertificate() {
		KeyPair external = MtlsTestSupport.generateEcKeyPair();
		CaConfig adopted = adopt(external, " step-ca user CA");

		assertThat(adopted.backend()).isEqualTo("external");
		assertThat(adopted.keyReference()).as("stored without the comment").isEqualTo(keyLine(external));
		assertThat(adopted.algorithm()).as("the key's own curve").isEqualTo("ecdsa-p256");
		assertThat(caRotation.trustedCaKeys("user").block()).as("published to the user CA's trusted set")
				.anyMatch(line -> line.startsWith(keyLine(external) + " ") || line.equals(keyLine(external)));

		ResolvedIdentity ecdsa = resolve(ecdsaUserCert(external, "cert-alice@corp.example", List.of("deploy", "ops")));
		assertThat(ecdsa.getResolved()).isTrue();
		assertThat(ecdsa.getIdentity()).isEqualTo("alice@corp.example");
		assertThat(ecdsa.getPrincipalsList()).containsExactly("deploy", "ops");

		ResolvedIdentity securityKey = resolve(skEd25519UserCert(external, "cert-bob@corp.example", List.of("bob")));
		assertThat(securityKey.getResolved()).as("an sk-ssh-ed25519 certificate the external key signed").isTrue();
		assertThat(securityKey.getIdentity()).isEqualTo("bob@corp.example");
		assertThat(securityKey.getPrincipalsList()).containsExactly("bob");

		// Another key, even with a key id the pattern admits, is not the trusted CA.
		KeyPair stranger = MtlsTestSupport.generateEcKeyPair();
		assertThat(resolve(ecdsaUserCert(stranger, "cert-alice@corp.example", List.of("deploy"))).getResolved())
				.isFalse();
	}

	/**
	 * An organisation's own CA may restrict a certificate to one command (a CI or
	 * backup key). Nothing downstream enforces {@code force-command}, so such a
	 * certificate is refused rather than given a full shell, and the decision log
	 * says why.
	 */
	@Test
	void aCertificateRestrictedToOneCommandIsRefused() {
		KeyPair external = MtlsTestSupport.generateEcKeyPair();
		adopt(external, "");
		Map<String, Long> before = refusals();
		byte[] forceCommand = new SshWriter().writeString("force-command")
				.writeString(new SshWriter().writeString("/usr/local/bin/backup").toByteArray()).toByteArray();

		assertThat(resolve(ecdsaUserCert(external, "cert-backup@corp.example", List.of("backup"), forceCommand))
				.getResolved()).isFalse();
		assertThat(refusals().getOrDefault("force_command_not_supported", 0L)
				- before.getOrDefault("force_command_not_supported", 0L)).isEqualTo(1L);
		// The same certificate without the option resolves: the refusal is the
		// option's.
		assertThat(resolve(ecdsaUserCert(external, "cert-backup@corp.example", List.of("backup"))).getResolved())
				.isTrue();
	}

	@Test
	void theControlPlaneNeverSignsWithAnExternalCa() {
		adopt(MtlsTestSupport.generateEcKeyPair(), "");

		assertThatThrownBy(() -> caSigner.activeSigner("user").block())
				.isInstanceOf(CaSignerService.NoSignerAvailable.class).hasMessageContaining("never signs");
	}

	/**
	 * The key id goes through the external pattern and then the identity rules: a
	 * key id the pattern does not admit, one naming no one, a service account, and
	 * an identity that could pass for another resolve to nothing, and the decision
	 * log says why.
	 */
	@Test
	void keyIdsThatNameNoOneOrCouldPassForAnotherDoNotResolve() {
		KeyPair external = MtlsTestSupport.generateEcKeyPair();
		adopt(external, "");
		String unique = UUID.randomUUID().toString().substring(0, 8);
		Map<String, Long> before = refusals();

		for (String keyId : List.of("alice-" + unique + "@corp.example", "cert-approle", "cert-sa:deploy-" + unique,
				"cert-Kate-" + unique + "@corp.example")) {
			assertThat(resolve(ecdsaUserCert(external, keyId, List.of("deploy"))).getResolved()).as(keyId).isFalse();
		}

		Map<String, Long> after = refusals();
		for (String reason : List.of("external_key_id_unmapped", "external_key_id_generic",
				"service_account_not_allowed", "identity_not_accepted")) {
			assertThat(after.getOrDefault(reason, 0L) - before.getOrDefault(reason, 0L)).as(reason).isEqualTo(1L);
		}
	}

	private Map<String, Long> refusals() {
		return db
				.sql("SELECT coalesce(detail->>'reason', '') AS reason, count(*) AS refused FROM runtime.audit_event"
						+ " WHERE action = 'usercert.resolve' AND outcome = 'denied' GROUP BY 1")
				.map(row -> Map.entry(row.get("reason", String.class), row.get("refused", Long.class))).all()
				.collectMap(Map.Entry::getKey, Map.Entry::getValue).block();
	}

	@Test
	void onlyTheUserCaCanBeExternal() {
		String line = keyLine(MtlsTestSupport.generateEcKeyPair());
		for (String kind : List.of("session", "host")) {
			CaConfig before = caConfigs.findByCaKindAndRotationState(kind, "active").block();
			long rows = caConfigs.count().block();

			ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
					() -> caConfigService.rotate(before.id(), ACTOR, "external", line, null).block());

			assertThat(problem).as(kind).isNotNull();
			assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
			assertThat(problem.getMessage()).contains("only the user CA");
			assertThat(caConfigs.count().block()).as("nothing is written").isEqualTo(rows);
			assertThat(caConfigs.findByCaKindAndRotationState(kind, "active").block().id()).isEqualTo(before.id());
		}

		// The schema refuses it too, whatever path writes the row.
		assertThatThrownBy(() -> db.sql("INSERT INTO config.ca_config (id, name, ca_kind, backend, key_reference,"
				+ " algorithm, rotation_state, origin) VALUES (:id, :name, 'session', 'external', :ref, 'ecdsa-p256',"
				+ " 'expired', 'api')").bind("id", UUID.randomUUID()).bind("name", "external-" + UUID.randomUUID())
				.bind("ref", line).fetch().rowsUpdated().block()).isInstanceOf(DataIntegrityViolationException.class)
				.hasMessageContaining("ca_config_external_user_only");
	}

	/**
	 * The session CA's own key pasted as the external user CA would let every
	 * certificate the Control Plane signs for a session also log users in, and the
	 * reverse: one key never backs two kinds.
	 */
	@Test
	void theSessionCasKeyCannotBecomeTheExternalUserCa() {
		String sessionKey = caRotation.trustedCaKeys("session").block().get(0);
		CaConfig before = caConfigs.findByCaKindAndRotationState("user", "active").block();

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> caConfigService.rotate(before.id(), ACTOR, "external", sessionKey, null).block());

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(caConfigs.findByCaKindAndRotationState("user", "incoming").block()).isNull();
	}

	@Test
	void anExternalKeyThatIsNotEcdsaIsRefusedBeforeAnythingIsWritten() {
		CaConfig before = caConfigs.findByCaKindAndRotationState("user", "active").block();
		String ed25519 = "ssh-ed25519 " + java.util.Base64.getEncoder()
				.encodeToString(new SshWriter().writeString("ssh-ed25519").writeString(new byte[32]).toByteArray());

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> caConfigService.rotate(before.id(), ACTOR, "external", ed25519, null).block());

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
		assertThat(problem.getMessage()).contains("must be ECDSA");
		assertThat(caConfigs.findByCaKindAndRotationState("user", "incoming").block()).isNull();
	}

	private CaConfig adopt(KeyPair external, String comment) {
		CaConfig active = caConfigs.findByCaKindAndRotationState("user", "active").block();
		CaConfig incoming = caConfigService.rotate(active.id(), ACTOR, "external", keyLine(external) + comment, null)
				.block();
		return rotationSteps.promote(incoming.id(), ACTOR).block();
	}

	private static String keyLine(KeyPair keyPair) {
		return SshEcdsaPublicKeys.toAuthorizedKey((ECPublicKey) keyPair.getPublic(), CaKeyType.ECDSA_NISTP256, null);
	}

	private ResolvedIdentity resolve(byte[] certificate) {
		EnrolledGateway gateway = enroll("gw-external-ca-" + UUID.randomUUID());
		SslContext ssl = MtlsTestSupport.clientSslContext(caCertificate(), gateway.certificate(),
				gateway.keyPair().getPrivate());
		ManagedChannel channel = MtlsTestSupport.channel(grpcPort(), ssl);
		try {
			return OuterLegAuthGrpc.newBlockingStub(channel)
					.resolveUserCert(ResolveUserCertRequest.newBuilder()
							.setCertificateBlob(ByteString.copyFrom(certificate)).setSourceIp("10.50.0.1").build())
					.getIdentity();
		} finally {
			shutdown(channel);
		}
	}

	/**
	 * A user certificate for a fresh ECDSA P-256 key, as step-ca would issue it.
	 */
	private static byte[] ecdsaUserCert(KeyPair ca, String keyId, List<String> principals) {
		return ecdsaUserCert(ca, keyId, principals, new byte[0]);
	}

	private static byte[] ecdsaUserCert(KeyPair ca, String keyId, List<String> principals, byte[] criticalOptions) {
		ECPublicKey userKey = (ECPublicKey) MtlsTestSupport.generateEcKeyPair().getPublic();
		SshWriter tbs = new SshWriter().writeString(CaKeyType.ECDSA_NISTP256.certTypeName()).writeString(nonce())
				.writeBytes(SshEcdsaPublicKeys.encodeCurveAndPoint(userKey, CaKeyType.ECDSA_NISTP256));
		return signed(ca, tbs, keyId, principals, criticalOptions);
	}

	/**
	 * A user certificate for a FIDO security key: the certified key is an Ed25519
	 * public key plus its application string, and the CA signs it like any other.
	 */
	private static byte[] skEd25519UserCert(KeyPair ca, String keyId, List<String> principals) {
		byte[] securityKey = new byte[32];
		RANDOM.nextBytes(securityKey);
		SshWriter tbs = new SshWriter().writeString("sk-ssh-ed25519-cert-v01@openssh.com").writeString(nonce())
				.writeString(securityKey).writeString("ssh:");
		return signed(ca, tbs, keyId, principals, new byte[0]);
	}

	private static byte[] signed(KeyPair ca, SshWriter certifiedKey, String keyId, List<String> principals,
			byte[] criticalOptions) {
		SshWriter packed = new SshWriter();
		principals.forEach(packed::writeString);
		Instant now = Instant.now();
		byte[] toBeSigned = certifiedKey.writeUint64(RANDOM.nextLong() & Long.MAX_VALUE)
				.writeUint32(CertType.USER.value()).writeString(keyId).writeString(packed.toByteArray())
				.writeUint64(now.minusSeconds(60).getEpochSecond()).writeUint64(now.plusSeconds(600).getEpochSecond())
				.writeString(criticalOptions).writeString(new byte[0]).writeString(new byte[0])
				.writeString(SshEcdsaPublicKeys.encode((ECPublicKey) ca.getPublic(), CaKeyType.ECDSA_NISTP256))
				.toByteArray();
		try {
			Signature signer = Signature.getInstance(CaKeyType.ECDSA_NISTP256.signatureAlgorithm());
			signer.initSign(ca.getPrivate());
			signer.update(toBeSigned);
			byte[] signature = EcdsaSignatures.encodeSignatureBlob(CaKeyType.ECDSA_NISTP256,
					EcdsaSignatures.fromDer(signer.sign()));
			return new SshWriter().writeBytes(toBeSigned).writeString(signature).toByteArray();
		} catch (java.security.GeneralSecurityException e) {
			throw new IllegalStateException(e);
		}
	}

	private static byte[] nonce() {
		byte[] nonce = new byte[32];
		RANDOM.nextBytes(nonce);
		return nonce;
	}
}
