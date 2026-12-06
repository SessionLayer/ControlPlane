package io.sessionlayer.controlplane.ca.backend.azure;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.support.TestImages;
import io.sessionlayer.controlplane.testnode.TestSshNode;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.lifecycle.Startables;
import org.testcontainers.utility.DockerImageName;

/**
 * The {@code azure_keyvault} backend against Lowkey Vault, with tokens from the
 * assumed-identity managed-identity emulator.
 *
 * <p>
 * The production {@link AzureKeyVaultSignerFactory} runs unmodified in a child
 * JVM (see {@link ManagedIdentityJvmMain} for why), with
 * {@code credential=MANAGED_IDENTITY} and challenge-resource verification on.
 * Adoption goes through {@link AzureKeyVaultCaProvisioner}, signing through the
 * signer {@code CaSignerService} composes, and every signature is checked here,
 * in this JVM, against the key as the vault's JSON describes it, not against
 * anything the Control Plane computed.
 */
class AzureKeyVaultLowkeyIT {

	private static final int IDENTITY_PORT = 80;
	private static final String KEY_VAULT_RESOURCE_HOST = "vault.azure.net";
	private static final String MAIN = "main";
	private static final SecureRandom RANDOM = new SecureRandom();

	@TempDir
	static Path workDir;

	private static LowkeyVault vault;
	private static LowkeyVault foreignVault;
	private static GenericContainer<?> identity;
	private static LowkeyVault.Trust trust;
	private static ManagedIdentityJvm jvm;

	@SuppressWarnings("resource")
	@BeforeAll
	static void start() throws Exception {
		vault = new LowkeyVault("localhost");
		// A vault whose challenge asks for a token for real Key Vault, which is what
		// a hostile or misconfigured endpoint at the vault URI would do.
		foreignVault = new LowkeyVault(KEY_VAULT_RESOURCE_HOST);
		identity = new GenericContainer<>(DockerImageName.parse(TestImages.ASSUMED_IDENTITY))
				.withExposedPorts(IDENTITY_PORT)
				.waitingFor(Wait.forHttp("/metadata/identity/.well-known/openid-configuration").forPort(IDENTITY_PORT));
		Startables.deepStart(vault.container(), foreignVault.container(), identity).join();
		trust = vault.trust(workDir);
		jvm = ManagedIdentityJvm.start(workDir, identityEndpoint(), trust, vault.address());
		factory(MAIN, vault.vaultUri(), "PT10S");
	}

	@AfterAll
	static void stop() throws Exception {
		try (AutoCloseable child = jvm;
				AutoCloseable a = vault;
				AutoCloseable b = foreignVault;
				AutoCloseable c = identity::stop) {
			// closed in reverse: the token emulator, the vaults, then the child JVM
		}
	}

	private static String identityEndpoint() throws Exception {
		return "http://" + InetAddress.getByName(identity.getHost()).getHostAddress() + ":"
				+ identity.getMappedPort(IDENTITY_PORT) + "/metadata/identity/oauth2/token";
	}

	/**
	 * The query parameters of every token request the identity emulator has served,
	 * read from its access log.
	 */
	private static List<Map<String, String>> tokenRequests() {
		String request = "GET /metadata/identity/oauth2/token?";
		List<Map<String, String>> requests = new ArrayList<>();
		for (String line : identity.getLogs().split("\n")) {
			int at = line.indexOf(request);
			if (at < 0) {
				continue;
			}
			Map<String, String> parameters = new HashMap<>();
			for (String pair : line.substring(at + request.length()).split(" ")[0].split("&")) {
				int eq = pair.indexOf('=');
				parameters.put(URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8),
						URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8));
			}
			requests.add(parameters);
		}
		return requests;
	}

	private static String createKey(String vaultUri) throws Exception {
		return jvm.call("admin-create", vaultUri, "ssh-ca-" + UUID.randomUUID()).value(1);
	}

	/**
	 * The key's public half, rebuilt here from the x and y the vault's JSON
	 * carries.
	 */
	private static ECPublicKey jwkPublicKey(String kid) throws Exception {
		ManagedIdentityJvm.Reply jwk = jvm.call("admin-jwk", kid);
		AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
		parameters.init(new ECGenParameterSpec("secp256r1"));
		ECPoint point = new ECPoint(new BigInteger(1, Base64.getUrlDecoder().decode(jwk.value(1))),
				new BigInteger(1, Base64.getUrlDecoder().decode(jwk.value(2))));
		return (ECPublicKey) KeyFactory.getInstance("EC")
				.generatePublic(new ECPublicKeySpec(point, parameters.getParameterSpec(ECParameterSpec.class)));
	}

	/**
	 * Adopts {@code kid} as a CA key and returns the pinned public key, base64
	 * SPKI.
	 */
	private static String adopt(String kid) throws Exception {
		ManagedIdentityJvm.Reply adopted = jvm.call("adopt", MAIN, kid);
		assertThat(adopted.value(1)).isEqualTo(kid);
		return adopted.value(2);
	}

	private static byte[] message() {
		byte[] message = new byte[48];
		RANDOM.nextBytes(message);
		return message;
	}

	private static ManagedIdentityJvm.Reply signDigest(String factory, String kid, String pinnedSpki, byte[] message)
			throws Exception {
		byte[] digest = MessageDigest.getInstance("SHA-256").digest(message);
		return jvm.call("sign-digest", factory, kid, pinnedSpki, Base64.getEncoder().encodeToString(digest));
	}

	private static boolean verifiesP1363(ECPublicKey key, byte[] message, byte[] p1363) throws Exception {
		Signature verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
		verifier.initVerify(key);
		verifier.update(message);
		return verifier.verify(p1363);
	}

	@Test
	void adoptionPinsTheVersionedKeyWithATokenFromTheManagedIdentityEndpoint() throws Exception {
		String kid = createKey(vault.vaultUri());

		String pinned = adopt(kid);

		assertThat(Base64.getDecoder().decode(pinned)).isEqualTo(jwkPublicKey(kid).getEncoded());
		// The App Service managed-identity protocol (api-version 2019-08-01), asked for
		// the resource the vault's challenge named.
		assertThat(tokenRequests()).anyMatch(query -> "2019-08-01".equals(query.get("api-version"))
				&& "https://localhost".equals(query.get("resource")));
	}

	@Test
	void signaturesAre64ByteP1363ThatVerifyAgainstTheVaultsOwnKey() throws Exception {
		String kid = createKey(vault.vaultUri());
		String pinned = adopt(kid);
		ECPublicKey vaultKey = jwkPublicKey(kid);

		for (int i = 0; i < 8; i++) {
			byte[] message = message();
			byte[] signature = Base64.getDecoder().decode(signDigest(MAIN, kid, pinned, message).value(1));
			assertThat(signature).hasSize(64);
			assertThat(verifiesP1363(vaultKey, message, signature)).isTrue();
		}
	}

	/**
	 * Key Vault returns r and s as two fixed 32-byte halves; OpenSSH wants each as
	 * a minimal mpint, with a 0x00 in front when the top bit is set. A certificate
	 * is signed until one needs that byte, and that one must verify here and be
	 * accepted by a real sshd.
	 */
	@Test
	void certificatesCarryCanonicalOpenSshSignaturesThatSshdAccepts() throws Exception {
		String kid = createKey(vault.vaultUri());
		String pinned = adopt(kid);
		ECPublicKey vaultKey = jwkPublicKey(kid);
		byte[] vaultKeyBlob = sshKeyBlob(vaultKey);

		// The node trusts the CA line encoded here from the vault's key, so a
		// certificate naming any other encoding of the CA is refused.
		try (GenericContainer<?> node = TestSshNode
				.start("ecdsa-sha2-nistp256 " + Base64.getEncoder().encodeToString(vaultKeyBlob) + " lowkey-ca")) {
			byte[] innerKey = TestSshNode.generateInnerKey(node, "/tmp/inner");
			String withSignByte = null;
			for (int i = 0; i < 64 && withSignByte == null; i++) {
				String line = jvm
						.call("sign-cert", MAIN, kid, pinned, Base64.getEncoder().encodeToString(innerKey), "deploy")
						.value(1);
				SignedCertificate certificate = SignedCertificate.parse(line);
				assertThat(certificate.signatureKey()).isEqualTo(vaultKeyBlob);
				assertThat(certificate.verifies(vaultKey)).isTrue();
				for (byte[] mpint : List.of(certificate.r(), certificate.s())) {
					assertThat(mpint[0] & 0x80).as("an mpint is never negative").isZero();
					if (mpint[0] == 0) {
						assertThat(mpint.length > 1 && (mpint[1] & 0x80) != 0).as("no superfluous leading zero")
								.isTrue();
						withSignByte = line;
					}
				}
			}
			assertThat(withSignByte).as("64 signatures without a top bit set in r or s").isNotNull();
			TestSshNode.installCertificate(node, "/tmp/inner-cert.pub", withSignByte);
			assertThat(TestSshNode.handshake(node, "/tmp/inner", "/tmp/inner-cert.pub", "deploy"))
					.contains("HANDSHAKE_OK");
		}
	}

	/**
	 * Rotation in Key Vault is a new version of the key. The CA adopted at the old
	 * version keeps signing with exactly that version, the new version is adopted
	 * as a different key, and neither pin is satisfied by the other version.
	 */
	@Test
	void aNewKeyVersionIsADifferentPinnedKeyAndTheOldVersionKeepsSigning() throws Exception {
		String v1 = createKey(vault.vaultUri());
		String pinnedV1 = adopt(v1);
		String v2 = jvm.call("admin-create", vault.vaultUri(), keyName(v1)).value(1);
		assertThat(v2).isNotEqualTo(v1).startsWith(v1.substring(0, v1.lastIndexOf('/') + 1));

		String pinnedV2 = adopt(v2);

		assertThat(pinnedV2).isNotEqualTo(pinnedV1);
		byte[] message = message();
		assertThat(verifiesP1363(jwkPublicKey(v1), message,
				Base64.getDecoder().decode(signDigest(MAIN, v1, pinnedV1, message).value(1)))).isTrue();
		assertThat(verifiesP1363(jwkPublicKey(v2), message,
				Base64.getDecoder().decode(signDigest(MAIN, v2, pinnedV2, message).value(1)))).isTrue();

		ManagedIdentityJvm.Reply crossed = signDigest(MAIN, v2, pinnedV1, message);
		assertThat(crossed.ok()).isFalse();
		assertThat(crossed.retryable()).isEqualTo("false");
		assertThat(crossed.message()).contains("does not verify against the pinned public key");
	}

	/**
	 * A signature costs Key Vault one sign request (two on a fresh client: the
	 * first, unauthenticated, draws the bearer challenge). No key read comes first:
	 * it would be a second call, with its own retries, inside the signing budget,
	 * and it needs a permission the signer has no use for.
	 */
	@Test
	void aSignatureSendsOnlySignRequestsAndReadsNoKey() throws Exception {
		String kid = createKey(vault.vaultUri());
		String pinned = adopt(kid);
		String fresh = "fresh-" + UUID.randomUUID();
		factory(fresh, vault.vaultUri(), "PT10S");
		String path = URI.create(kid).getPath();
		int before = vault.requests().size();

		assertThat(signDigest(fresh, kid, pinned, message()).ok()).isTrue();

		List<String> requests = vault.requests();
		assertThat(requests.subList(before, requests.size())).filteredOn(request -> request.contains(path)).isNotEmpty()
				.allMatch(request -> request.startsWith("POST " + path + "/sign?"));
	}

	@Test
	void anUnversionedReferenceIsRefusedAtAdoption() throws Exception {
		String kid = createKey(vault.vaultUri());

		ManagedIdentityJvm.Reply refused = jvm.call("adopt", MAIN, kid.substring(0, kid.lastIndexOf('/')));

		assertThat(refused.chain()).startsWith("InvalidKeyReference");
		assertThat(refused.message()).contains("has no key version");
	}

	/**
	 * Lowkey answers a disabled key's sign with 500 and its read with 404; Key
	 * Vault answers both with 403. Either way nothing is signed or adopted, and
	 * re-enabling the key shows that the disable was what refused.
	 */
	@Test
	void aDisabledKeyFailsClosedAtSigningAndAtAdoption() throws Exception {
		String kid = createKey(vault.vaultUri());
		String pinned = adopt(kid);
		assertThat(signDigest(MAIN, kid, pinned, message()).ok()).isTrue();

		jvm.call("admin-enable", kid, "false");
		try {
			ManagedIdentityJvm.Reply signing = signDigest(MAIN, kid, pinned, message());
			assertThat(signing.ok()).isFalse();
			assertThat(signing.chain()).startsWith("KeyVaultSigningException>");
			assertThat(signing.status()).isEqualTo("500");

			ManagedIdentityJvm.Reply adoption = jvm.call("adopt", MAIN, kid);
			assertThat(adoption.ok()).isFalse();
			assertThat(adoption.status()).isEqualTo("404");
		} finally {
			jvm.call("admin-enable", kid, "true");
		}
		assertThat(signDigest(MAIN, kid, pinned, message()).ok()).isTrue();
	}

	@Test
	void aKeyVersionTheVaultDoesNotHaveIsRefused() throws Exception {
		String kid = createKey(vault.vaultUri());
		String pinned = adopt(kid);
		String missing = kid.substring(0, kid.lastIndexOf('/') + 1) + HexFormat.of().formatHex(randomBytes(16));

		ManagedIdentityJvm.Reply adoption = jvm.call("adopt", MAIN, missing);
		assertThat(adoption.ok()).isFalse();
		assertThat(adoption.status()).isEqualTo("404");

		ManagedIdentityJvm.Reply signing = signDigest(MAIN, missing, pinned, message());
		assertThat(signing.ok()).isFalse();
		assertThat(signing.chain()).startsWith("KeyVaultSigningException>");
		assertThat(signing.status()).isEqualTo("404");
		assertThat(signing.retryable()).isEqualTo("false");
	}

	/**
	 * A vault that stops answering costs a signature its timeouts, not a hang: the
	 * kernel still accepts the connection, so only the response timeout ends each
	 * attempt.
	 */
	@Test
	void aVaultThatStopsAnsweringFailsTheSignatureAsRetryable() throws Exception {
		String kid = createKey(vault.vaultUri());
		String pinned = adopt(kid);
		String impatient = "impatient-" + UUID.randomUUID();
		factory(impatient, vault.vaultUri(), "PT2S");
		assertThat(signDigest(impatient, kid, pinned, message()).ok()).isTrue();

		vault.pause();
		ManagedIdentityJvm.Reply signing;
		long started = System.nanoTime();
		try {
			signing = signDigest(impatient, kid, pinned, message());
		} finally {
			vault.unpause();
		}
		Duration took = Duration.ofNanos(System.nanoTime() - started);

		assertThat(signing.ok()).isFalse();
		assertThat(signing.chain()).startsWith("KeyVaultSigningException>");
		assertThat(signing.retryable()).isEqualTo("true");
		// Two attempts of 2 s and the pause between them, with room for a loaded
		// machine.
		assertThat(took).isLessThan(AzureKeyVaultSignerFactory.worstCase(Duration.ofSeconds(2)).plusSeconds(4));
		assertThat(signDigest(impatient, kid, pinned, message()).ok()).isTrue();
	}

	/**
	 * With no token there is no signature: a managed-identity endpoint that refuses
	 * connections fails signing, in a JVM that has never held a token (msal4j
	 * caches managed-identity tokens per process). Adoption takes its token the
	 * same way. It is not repeated here, because each attempt spends about 45
	 * seconds in msal4j's and azure-core's retries.
	 */
	@Test
	void aManagedIdentityEndpointThatIsDownFailsClosed() throws Exception {
		String kid = createKey(vault.vaultUri());
		String pinned = adopt(kid);
		int closedPort;
		try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
			closedPort = socket.getLocalPort();
		}

		try (ManagedIdentityJvm tokenless = ManagedIdentityJvm.start(workDir,
				"http://127.0.0.1:" + closedPort + "/metadata/identity/oauth2/token", trust, vault.address())) {
			assertThat(tokenless.call("factory", MAIN, vault.vaultUri(), "PT10S").ok()).isTrue();

			ManagedIdentityJvm.Reply signing = tokenless.call("sign-digest", MAIN, kid, pinned,
					Base64.getEncoder().encodeToString(randomBytes(32)));
			assertThat(signing.ok()).isFalse();
			assertThat(signing.chain()).startsWith("KeyVaultSigningException>")
					.contains("ClientAuthenticationException");
		}
	}

	/**
	 * The vault URI's server answers with a challenge for real Key Vault's
	 * resource. The production client refuses before asking for a token, so no Key
	 * Vault token is ever issued for, or sent to, that server. A client built with
	 * {@code disableChallengeResourceVerification()} reads the key, and shows which
	 * token it would have handed over.
	 */
	@Test
	void aChallengeForAnotherResourceGetsNoToken() throws Exception {
		String foreignKid = jvm.call("admin-create", foreignVault.vaultUri(), "ssh-ca-" + UUID.randomUUID()).value(1);
		String foreign = "foreign-" + UUID.randomUUID();
		factory(foreign, foreignVault.vaultUri(), "PT10S");

		ManagedIdentityJvm.Reply adoption = jvm.call("adopt", foreign, foreignKid);
		assertThat(adoption.ok()).isFalse();
		assertThat(adoption.message()).contains("does not match the requested domain");

		ManagedIdentityJvm.Reply signing = jvm.call("sign-digest", foreign, foreignKid,
				Base64.getEncoder().encodeToString(jwkPublicKey(foreignKid).getEncoded()),
				Base64.getEncoder().encodeToString(randomBytes(32)));
		assertThat(signing.ok()).isFalse();
		assertThat(signing.chain()).startsWith("KeyVaultSigningException>");

		assertThat(tokenRequests()).isNotEmpty()
				.noneMatch(query -> String.valueOf(query.get("resource")).contains(KEY_VAULT_RESOURCE_HOST));

		String version = foreignKid.substring(foreignKid.lastIndexOf('/') + 1);
		ManagedIdentityJvm.Reply unverified = jvm.call("unverified-get", foreignVault.vaultUri(), keyName(foreignKid),
				version);
		assertThat(unverified.value(1)).isEqualTo("https://" + KEY_VAULT_RESOURCE_HOST + "/.default");
	}

	/** {@code name} in {@code https://<vault>/keys/<name>/<version>}. */
	private static String keyName(String kid) {
		return URI.create(kid).getPath().split("/")[2];
	}

	private static void factory(String name, String vaultUri, String timeout) throws Exception {
		assertThat(jvm.call("factory", name, vaultUri, timeout).ok()).isTrue();
	}

	private static byte[] randomBytes(int length) {
		byte[] bytes = new byte[length];
		RANDOM.nextBytes(bytes);
		return bytes;
	}

	/**
	 * The SSH wire encoding of a P-256 key, built here from RFC 5656, section 3.1.
	 */
	private static byte[] sshKeyBlob(ECPublicKey key) {
		ByteArrayOutputStream point = new ByteArrayOutputStream();
		point.write(0x04);
		point.writeBytes(fixed32(key.getW().getAffineX()));
		point.writeBytes(fixed32(key.getW().getAffineY()));
		ByteArrayOutputStream blob = new ByteArrayOutputStream();
		writeString(blob, "ecdsa-sha2-nistp256".getBytes(StandardCharsets.US_ASCII));
		writeString(blob, "nistp256".getBytes(StandardCharsets.US_ASCII));
		writeString(blob, point.toByteArray());
		return blob.toByteArray();
	}

	private static byte[] fixed32(BigInteger value) {
		byte[] magnitude = value.toByteArray();
		byte[] out = new byte[32];
		int copy = Math.min(magnitude.length, 32);
		System.arraycopy(magnitude, magnitude.length - copy, out, 32 - copy, copy);
		return out;
	}

	private static void writeString(ByteArrayOutputStream out, byte[] value) {
		out.writeBytes(ByteBuffer.allocate(4).putInt(value.length).array());
		out.writeBytes(value);
	}

	/**
	 * An OpenSSH ECDSA certificate (PROTOCOL.certkeys) read field by field: the
	 * signed part, the signature key, and the signature's r and s mpints.
	 */
	private record SignedCertificate(byte[] signed, byte[] signatureKey, byte[] r, byte[] s) {

		static SignedCertificate parse(String certificateLine) {
			byte[] blob = Base64.getDecoder().decode(certificateLine.split(" ")[1]);
			ByteBuffer in = ByteBuffer.wrap(blob);
			assertThat(new String(string(in), StandardCharsets.US_ASCII))
					.isEqualTo("ecdsa-sha2-nistp256-cert-v01@openssh.com");
			string(in); // nonce
			string(in); // curve
			string(in); // public key
			in.getLong(); // serial
			in.getInt(); // type
			string(in); // key id
			string(in); // principals
			in.getLong(); // valid after
			in.getLong(); // valid before
			string(in); // critical options
			string(in); // extensions
			string(in); // reserved
			byte[] signatureKey = string(in);
			byte[] signed = Arrays.copyOf(blob, in.position());
			ByteBuffer signature = ByteBuffer.wrap(string(in));
			assertThat(in.hasRemaining()).isFalse();
			assertThat(new String(string(signature), StandardCharsets.US_ASCII)).isEqualTo("ecdsa-sha2-nistp256");
			ByteBuffer rs = ByteBuffer.wrap(string(signature));
			byte[] r = string(rs);
			byte[] s = string(rs);
			assertThat(rs.hasRemaining()).isFalse();
			return new SignedCertificate(signed, signatureKey, r, s);
		}

		boolean verifies(ECPublicKey key) throws Exception {
			byte[] p1363 = new byte[64];
			System.arraycopy(fixed32(new BigInteger(r)), 0, p1363, 0, 32);
			System.arraycopy(fixed32(new BigInteger(s)), 0, p1363, 32, 32);
			Signature verifier = Signature.getInstance("SHA256withECDSAinP1363Format");
			verifier.initVerify(key);
			verifier.update(signed);
			return verifier.verify(p1363);
		}

		private static byte[] string(ByteBuffer in) {
			byte[] value = new byte[in.getInt()];
			in.get(value);
			return value;
		}
	}
}
