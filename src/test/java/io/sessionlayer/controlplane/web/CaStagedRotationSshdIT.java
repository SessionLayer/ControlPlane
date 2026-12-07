package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.api.model.CaPublicKey;
import io.sessionlayer.controlplane.api.model.CaTrustedKey;
import io.sessionlayer.controlplane.ca.CaProvisioningService;
import io.sessionlayer.controlplane.ca.CaSignerService;
import io.sessionlayer.controlplane.ca.CertificateRequest;
import io.sessionlayer.controlplane.ca.SigningDeadline;
import io.sessionlayer.controlplane.ca.cert.CertificateProfiles;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.AbstractConfigApiIT;
import io.sessionlayer.controlplane.support.CaConfigCleanup;
import io.sessionlayer.controlplane.testnode.TestSshNode;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.testcontainers.containers.Container;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.images.builder.Transferable;

/**
 * A session-CA rotation through the REST API, against a real {@code sshd} whose
 * {@code TrustedUserCAKeys} holds what the public-key export serves, installed
 * the way an operator's configuration management would. The Agent does not
 * manage that file, so the test installs the exported set itself.
 */
class CaStagedRotationSshdIT extends AbstractConfigApiIT {

	private static final AtomicLong SERIAL = new AtomicLong(1);

	@Autowired
	private CaProvisioningService provisioning;
	@Autowired
	private CaSignerService signers;
	@Autowired
	private CaConfigRepository caConfigs;
	@Autowired
	private DatabaseClient db;
	@Autowired
	private SigningDeadline signing;

	private String bearer;

	@BeforeEach
	void provision() {
		provisioning.provisionAll().block();
		bearer = tokenWith("svc-ca-sshd-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE,
				PlatformPermissions.CA_ROTATE, PlatformPermissions.NODE_ENROLL);
	}

	// deleteAll is safe for the reasons CaCrudIT gives: this context provisions no
	// CA on its own, and Failsafe runs ITs serially.
	@AfterEach
	void resetCas() {
		CaConfigCleanup.deleteAll(db);
	}

	/**
	 * Rotate, distribute the export, promote, drain: at no step does the node
	 * refuse a certificate the Control Plane has issued and not yet retired.
	 */
	@Test
	void aRotationThatDistributesTheExportBeforePromotingNeverRefusesASession() throws Exception {
		String original = activeSessionCaId();
		try (GenericContainer<?> node = TestSshNode.start(String.join("\n", trustedLines()))) {
			byte[] innerKey = TestSshNode.generateInnerKey(node, "/tmp/inner");
			String oldCert = sessionCertificate(innerKey);
			assertAccepted(node, oldCert, "old");

			String incoming = step(original, "rotate");
			List<String> duringRotation = trustedLines();
			assertThat(duringRotation).hasSize(2);
			// Nothing signs with an incoming key: certificates still come from the old one.
			assertThat(caKeyOf(sessionCertificate(innerKey))).isEqualTo(caKeyOf(oldCert));
			TestSshNode.trustUserCas(node, duringRotation);

			step(incoming, "promote");
			String newCert = sessionCertificate(innerKey);
			assertThat(caKeyOf(newCert)).isNotEqualTo(caKeyOf(oldCert));
			assertAccepted(node, newCert, "new");
			assertAccepted(node, oldCert, "old");

			// The old key's certificates can be valid for 5 more minutes.
			drain(original, Map.of()).expectStatus().isEqualTo(409);
			becameOutgoingAgo(original, Duration.ofMinutes(5).plus(signing.budget()).plusSeconds(1));
			drain(original, Map.of()).expectStatus().isOk();

			List<String> afterDrain = trustedLines();
			assertThat(afterDrain).singleElement().isEqualTo(duringRotation.get(1));
			TestSshNode.trustUserCas(node, afterDrain);
			assertAccepted(node, newCert, "new");
			assertRefused(node, oldCert, "old");
		}
	}

	/**
	 * Why the dwell before a promote matters: a node still holding the old export
	 * refuses every certificate the promoted key signs, until it installs the
	 * export that lists the new key.
	 */
	@Test
	void aNodeThatHasNotInstalledTheIncomingKeyRefusesCertificatesFromAnEarlyPromote() throws Exception {
		String original = activeSessionCaId();
		try (GenericContainer<?> node = TestSshNode.start(String.join("\n", trustedLines()))) {
			byte[] innerKey = TestSshNode.generateInnerKey(node, "/tmp/inner");

			step(step(original, "rotate"), "promote");
			String newCert = sessionCertificate(innerKey);
			assertRefused(node, newCert, "new");

			TestSshNode.trustUserCas(node, trustedLines());
			assertAccepted(node, newCert, "new");
		}
	}

	/**
	 * The host CA, as ProxyJump clients see it: an {@code ssh} client that trusts
	 * the host CA only through {@code @cert-authority} lines taken from the export
	 * verifies the host certificates the old and the new key sign, from the moment
	 * it installs the export until the old key is drained. A Gateway presents a
	 * host certificate the old key signed for up to the host-certificate lifetime,
	 * which is why the drain waits that long.
	 */
	@Test
	void aClientThatInstallsTheHostExportBeforeThePromoteVerifiesBothKeysUntilTheDrain() throws Exception {
		String original = activeCaId("host");
		List<String> beforeRotation = trustedLines("host");
		try (GenericContainer<?> node = TestSshNode.start(String.join("\n", trustedLines("session")))) {
			byte[] innerKey = TestSshNode.generateInnerKey(node, "/tmp/inner");
			TestSshNode.installCertificate(node, "/tmp/inner-cert.pub", sessionCertificate(innerKey));
			byte[] hostKey = hostKeyBlob(node);
			presentHostCertificate(node, hostKey);
			assertThat(hostVerification(node, beforeRotation)).contains("HANDSHAKE_OK");

			String incoming = step(original, "rotate");
			List<String> duringRotation = trustedLines("host");
			assertThat(duringRotation).hasSize(2).startsWith(beforeRotation.getFirst());
			step(incoming, "promote");
			presentHostCertificate(node, hostKey);

			assertThat(hostVerification(node, duringRotation)).contains("HANDSHAKE_OK");
			assertThat(hostVerification(node, beforeRotation)).as("a client that never installed the new line")
					.doesNotContain("HANDSHAKE_OK").contains("Host key verification failed");

			drain(original, Map.of()).expectStatus().isEqualTo(409).expectBody().jsonPath("$.detail")
					.value(detail -> assertThat((String) detail).contains("can be drained from"));
			becameOutgoingAgo(original, Duration.ofMinutes(59));
			drain(original, Map.of()).expectStatus().isEqualTo(409);
			becameOutgoingAgo(original, Duration.ofMinutes(1).plus(signing.budget()).plusSeconds(1));
			drain(original, Map.of()).expectStatus().isOk();
			assertThat(trustedLines("host")).containsExactly(duringRotation.get(1));
			assertThat(hostVerification(node, trustedLines("host"))).contains("HANDSHAKE_OK");
		}
	}

	private String activeSessionCaId() {
		return activeCaId("session");
	}

	private String activeCaId(String kind) {
		return caConfigs.findByCaKindAndRotationState(kind, "active").block().id().toString();
	}

	private List<String> trustedLines() {
		return trustedLines("session");
	}

	private List<String> trustedLines(String kind) {
		CaPublicKey exported = client.get().uri("/v1/cas/" + kind + "/public-key")
				.header("Authorization", "Bearer " + bearer).exchange().expectStatus().isOk()
				.expectBody(CaPublicKey.class).returnResult().getResponseBody();
		return exported.getTrusted().stream().map(CaTrustedKey::getOpensshPublicKey).toList();
	}

	private static byte[] hostKeyBlob(GenericContainer<?> node) throws Exception {
		String line = node.execInContainer("cat", "/etc/ssh/ssh_host_ecdsa_key.pub").getStdout().trim();
		return Base64.getDecoder().decode(line.split("\\s+")[1]);
	}

	/**
	 * Has the active host CA certify the node's host key for {@code localhost}, and
	 * makes sshd present it: sshd re-reads its configuration on SIGHUP.
	 */
	private void presentHostCertificate(GenericContainer<?> node, byte[] hostKeyBlob) throws Exception {
		Instant now = Instant.now();
		String hostCertificate = signers.activeSigner("host").block().signCertificate(new CertificateRequest(
				SshEcdsaPublicKeys.parse(hostKeyBlob),
				CertificateProfiles.gatewayHostCert("gw-rotation", List.of("localhost"),
						now.minus(Duration.ofMinutes(2)), now.plus(Duration.ofHours(1)), SERIAL.getAndIncrement())))
				.certificateLine();
		TestSshNode.installCertificate(node, "/etc/ssh/ssh_host_ecdsa_key-cert.pub", hostCertificate);
		node.execInContainer("sh", "-c", "grep -q '^HostCertificate' /etc/ssh/sshd_config || echo"
				+ " 'HostCertificate /etc/ssh/ssh_host_ecdsa_key-cert.pub' >> /etc/ssh/sshd_config; kill -HUP 1");
		for (int attempt = 0; attempt < 50; attempt++) {
			if (node.execInContainer("sh", "-c", "ssh-keyscan -c -p 22 localhost 2>/dev/null").getStdout()
					.contains(hostCertificate.split(" ")[1])) {
				return;
			}
			Thread.sleep(100);
		}
		throw new AssertionError("sshd did not start presenting the new host certificate");
	}

	/**
	 * An ssh client whose only host trust is {@code @cert-authority} lines for
	 * {@code lines}. With no plain host key in its known_hosts, it connects only
	 * when it verifies the host certificate.
	 */
	private static String hostVerification(GenericContainer<?> node, List<String> lines) throws Exception {
		StringBuilder knownHosts = new StringBuilder();
		for (String line : lines) {
			knownHosts.append("@cert-authority localhost ").append(line).append('\n');
		}
		node.copyFileToContainer(Transferable.of(knownHosts.toString()), "/tmp/known_hosts");
		Container.ExecResult result = node.execInContainer("ssh", "-i", "/tmp/inner", "-o",
				"CertificateFile=/tmp/inner-cert.pub", "-o", "UserKnownHostsFile=/tmp/known_hosts", "-o",
				"GlobalKnownHostsFile=/dev/null", "-o", "StrictHostKeyChecking=yes", "-o", "IdentitiesOnly=yes", "-o",
				"BatchMode=yes", "-o", "ConnectTimeout=5", "deploy@localhost", "echo HANDSHAKE_OK");
		return result.getStdout() + result.getStderr();
	}

	/** POSTs {@code /v1/cas/{id}/{step}} and returns the resulting CA's id. */
	private String step(String id, String step) {
		return (String) client.post().uri("/v1/cas/" + id + "/" + step).header("Authorization", "Bearer " + bearer)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(Map.of()).exchange().expectStatus().isOk()
				.expectBody(Map.class).returnResult().getResponseBody().get("id");
	}

	private WebTestClient.ResponseSpec drain(String id, Map<String, Object> body) {
		return client.post().uri("/v1/cas/" + id + "/drain").header("Authorization", "Bearer " + bearer)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(body).exchange();
	}

	/**
	 * Moves the moment {@code id} became outgoing into the past, as waiting would.
	 */
	private void becameOutgoingAgo(String id, Duration ago) {
		db.sql("UPDATE config.ca_config SET updated_at = updated_at - make_interval(secs => :secs)"
				+ " WHERE id = :id AND rotation_state = 'outgoing'").bind("secs", (double) ago.toSeconds())
				.bind("id", UUID.fromString(id)).fetch().rowsUpdated().block();
	}

	private String sessionCertificate(byte[] innerKeyBlob) {
		return signers.activeSigner("session").block()
				.signCertificate(new CertificateRequest(SshEcdsaPublicKeys.parse(innerKeyBlob),
						CertificateProfiles.innerLegSessionCert("sess-rotation", "alice@corp", "deploy", null,
								Set.of("shell"), SERIAL.getAndIncrement(), Instant.now())))
				.certificateLine();
	}

	/**
	 * The CA key in a certificate, as {@code ssh-keygen -L} would name it: its
	 * blob.
	 */
	private static String caKeyOf(String certificateLine) {
		return HexFormat.of().formatHex(CertificateCaKey.of(certificateLine));
	}

	private static void assertAccepted(GenericContainer<?> node, String certificateLine, String name) throws Exception {
		TestSshNode.installCertificate(node, "/tmp/" + name + "-cert.pub", certificateLine);
		assertThat(TestSshNode.handshake(node, "/tmp/inner", "/tmp/" + name + "-cert.pub", "deploy"))
				.as("the node accepts the " + name + " key's certificate").contains("HANDSHAKE_OK");
	}

	private static void assertRefused(GenericContainer<?> node, String certificateLine, String name) throws Exception {
		TestSshNode.installCertificate(node, "/tmp/" + name + "-cert.pub", certificateLine);
		assertThat(TestSshNode.handshake(node, "/tmp/inner", "/tmp/" + name + "-cert.pub", "deploy"))
				.as("the node refuses the " + name + " key's certificate").doesNotContain("HANDSHAKE_OK")
				.contains("Permission denied");
	}

	/**
	 * Reads the signature-key field of an OpenSSH ECDSA user certificate
	 * (PROTOCOL.certkeys).
	 */
	private static final class CertificateCaKey {

		static byte[] of(String certificateLine) {
			ByteBuffer in = ByteBuffer.wrap(Base64.getDecoder().decode(certificateLine.split(" ")[1]));
			for (int i = 0; i < 4; i++) {
				skip(in); // type, nonce, curve, public key
			}
			in.getLong(); // serial
			in.getInt(); // type
			skip(in); // key id
			skip(in); // principals
			in.getLong(); // valid after
			in.getLong(); // valid before
			skip(in); // critical options
			skip(in); // extensions
			skip(in); // reserved
			byte[] signatureKey = new byte[in.getInt()];
			in.get(signatureKey);
			return signatureKey;
		}

		private static void skip(ByteBuffer in) {
			int length = in.getInt();
			in.position(in.position() + length);
		}
	}
}
