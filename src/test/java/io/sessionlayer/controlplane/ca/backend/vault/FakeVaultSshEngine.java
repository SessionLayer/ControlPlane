package io.sessionlayer.controlplane.ca.backend.vault;

import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.CertificateRequest;
import io.sessionlayer.controlplane.ca.RawSignerCertSigner;
import io.sessionlayer.controlplane.ca.SignerCapabilities;
import io.sessionlayer.controlplane.ca.backend.SignerBackend;
import io.sessionlayer.controlplane.ca.cert.CertType;
import io.sessionlayer.controlplane.ca.cert.CertificateParameters;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.ca.sign.EcdsaSignatures;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ThreadLocalRandom;
import java.util.function.UnaryOperator;

/**
 * A Vault SSH engine double that behaves like the real one where it matters to
 * the Control Plane: it assembles and signs a real certificate from the request
 * <b>and its role settings</b> - role defaults fill an empty extension or
 * critical-option set, a role that refuses caller key ids substitutes its own,
 * {@code valid_after} is its clock minus {@code not_before_duration},
 * {@code valid_before} its clock plus the TTL, and principals come back sorted.
 * Each knob reproduces one way a real role or mount can be configured, so the
 * checks the Control Plane makes on what comes back are exercised against the
 * same shapes the real servers produce (the integration tests confirm them
 * against Vault and OpenBao).
 */
public final class FakeVaultSshEngine implements VaultSshEngine {

	public final KeyPair ca = p256();
	public final List<String> calls = new ArrayList<>();
	public SignRequest lastRequest;
	public String lastPublicKeyLine;

	public Clock clock = Clock.systemUTC();
	public Duration notBeforeDuration = Duration.ofSeconds(120);
	public Map<String, String> defaultExtensions = Map.of();
	public Map<String, String> defaultCriticalOptions = Map.of();
	public boolean allowUserKeyIds = true;
	public KeyPair signWith;
	public ECPublicKey nameCaKey;
	public ECPublicKey certifyInstead;
	public CertType typeOverride;
	public UnaryOperator<List<String>> principalsOverride;
	public UnaryOperator<byte[]> tamper;
	public String lineOverride;
	public RuntimeException failure;
	public VaultSshRole role = sessionRole();
	public String caKeyLineOverride;
	/** Issuers by id or name; each value is {@code [id, publicKeyLine]}. */
	public final Map<String, String[]> issuers = new HashMap<>();

	public static KeyPair p256() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
			generator.initialize(new ECGenParameterSpec("secp256r1"));
			return generator.generateKeyPair();
		} catch (Exception e) {
			throw new IllegalStateException(e);
		}
	}

	/** The role settings the documentation prescribes for the session CA. */
	public static VaultSshRole sessionRole() {
		return new VaultSshRole("ca", true, false, true, Duration.ofSeconds(120), Duration.ZERO, Map.of(), Map.of(),
				null, "");
	}

	public ECPublicKey caPublicKey() {
		return (ECPublicKey) ca.getPublic();
	}

	@Override
	public String caPublicKeyLine(String mount) {
		calls.add("GET /v1/" + mount + "/config/ca");
		throwIfFailing();
		return caKeyLineOverride != null
				? caKeyLineOverride
				: SshEcdsaPublicKeys.toAuthorizedKey(caPublicKey(), CaKeyType.ECDSA_NISTP256, null) + "\n";
	}

	@Override
	public Issuer readIssuer(String mount, String issuerRef) {
		calls.add("GET /v1/" + mount + "/issuer/" + issuerRef);
		throwIfFailing();
		String[] issuer = issuers.get(issuerRef);
		return new Issuer(issuer[0], issuer[1]);
	}

	@Override
	public VaultSshRole readRole(String mount, String roleName) {
		calls.add("GET /v1/" + mount + "/roles/" + roleName);
		throwIfFailing();
		return role;
	}

	@Override
	public SignedCertificate sign(String mount, String roleName, String publicKeyOpenSshLine, SignRequest request) {
		calls.add("POST /v1/" + mount + "/sign/" + roleName);
		lastRequest = request;
		lastPublicKeyLine = publicKeyOpenSshLine;
		throwIfFailing();
		if (lineOverride != null) {
			return new SignedCertificate(lineOverride);
		}
		ECPublicKey subject = certifyInstead != null
				? certifyInstead
				: SshEcdsaPublicKeys.parseAuthorizedKey(publicKeyOpenSshLine);
		Instant now = clock.instant();
		List<String> principals = new ArrayList<>(request.validPrincipals());
		principals.sort(null);
		if (principalsOverride != null) {
			principals = principalsOverride.apply(principals);
		}
		Set<String> extensions = request.extensions().isEmpty() ? defaultExtensions.keySet() : request.extensions();
		Map<String, String> critical = request.criticalOptions().isEmpty()
				? defaultCriticalOptions
				: request.criticalOptions();
		String keyId = allowUserKeyIds ? request.keyId() : "vault-token-0123456789abcdef";
		CertificateParameters params = new CertificateParameters(ThreadLocalRandom.current().nextLong(),
				typeOverride != null ? typeOverride : request.certType(), keyId, principals,
				now.minus(notBeforeDuration), now.plusSeconds(request.ttlSeconds()), new TreeMap<>(critical),
				new TreeSet<>(extensions));
		KeyPair signer = signWith != null ? signWith : ca;
		byte[] blob = new RawSignerCertSigner(new KeyPairBackend(signer, nameCaKey))
				.signCertificate(new CertificateRequest(subject, params)).blob();
		if (tamper != null) {
			blob = tamper.apply(blob);
		}
		return new SignedCertificate(
				CaKeyType.ECDSA_NISTP256.certTypeName() + " " + Base64.getEncoder().encodeToString(blob) + "\n");
	}

	private void throwIfFailing() {
		if (failure != null) {
			throw failure;
		}
	}

	/**
	 * Signs with {@code keyPair}; names {@code namedKey} in the certificate when
	 * set.
	 */
	private record KeyPairBackend(KeyPair keyPair, ECPublicKey namedKey) implements SignerBackend {

		@Override
		public CaKeyType keyType() {
			return CaKeyType.ECDSA_NISTP256;
		}

		@Override
		public ECPublicKey publicKey() {
			return namedKey != null ? namedKey : (ECPublicKey) keyPair.getPublic();
		}

		@Override
		public SignerCapabilities capabilities() {
			return SignerCapabilities.of(CaKeyType.ECDSA_NISTP256);
		}

		@Override
		public EcdsaSignatures.RS sign(byte[] toBeSigned) {
			try {
				Signature signature = Signature.getInstance("SHA256withECDSA");
				signature.initSign(keyPair.getPrivate());
				signature.update(toBeSigned);
				return EcdsaSignatures.fromDer(signature.sign());
			} catch (Exception e) {
				throw new IllegalStateException(e);
			}
		}
	}
}
