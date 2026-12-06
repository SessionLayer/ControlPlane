package io.sessionlayer.controlplane.ca.backend.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.CertificateRequest;
import io.sessionlayer.controlplane.ca.OpenSshCertificate;
import io.sessionlayer.controlplane.ca.backend.CaSigningFailedException;
import io.sessionlayer.controlplane.ca.backend.vault.VaultCaCertSigner.VaultSigningException;
import io.sessionlayer.controlplane.ca.cert.CertType;
import io.sessionlayer.controlplane.ca.cert.CertificateParameters;
import io.sessionlayer.controlplane.ca.cert.CertificateProfiles;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.ca.wire.SshReader;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Vault assembles the certificate itself, from the request and from its role,
 * so a misconfigured role yields a certificate that is validly signed and still
 * wrong. Every test here hands the signer such a certificate - one way a real
 * role or mount can produce it - and requires the signer to refuse it rather
 * than pass it on to the Gateway.
 */
class VaultCaCertSignerTest {

	private static final Instant NOW = Instant.parse("2026-12-06T12:00:00Z");
	private static final VaultSshKeyReference REFERENCE = VaultSshKeyReference.parse("ssh-session/roles/session");

	private final FakeVaultSshEngine vault = new FakeVaultSshEngine();
	private final ECPublicKey subject = (ECPublicKey) FakeVaultSshEngine.p256().getPublic();

	{
		vault.clock = Clock.fixed(NOW, ZoneOffset.UTC);
	}

	private VaultCaCertSigner signer() {
		return new VaultCaCertSigner(CaKeyType.ECDSA_NISTP256, vault, REFERENCE, vault.caPublicKey(),
				Clock.fixed(NOW, ZoneOffset.UTC));
	}

	private static CertificateParameters innerLeg(Set<String> capabilities) {
		return CertificateProfiles.innerLegSessionCert("0b9c6a51-2f4e-4c55-9d1e-7a3f0c2e8b10", "alice@corp", "deploy",
				null, capabilities, 7L, NOW);
	}

	private OpenSshCertificate sign(CertificateParameters params) {
		return signer().signCertificate(new CertificateRequest(subject, params));
	}

	private VaultSigningException refused(CertificateParameters params) {
		VaultSigningException refused = catchThrowableOfType(VaultSigningException.class, () -> sign(params));
		assertThat(refused).as("the signer must refuse the certificate").isNotNull();
		return refused;
	}

	@Test
	void sendsOnlyThePublicKeyAndTheInnerLegProfileToSign() {
		sign(innerLeg(Set.of("shell", "port_forward_local")));

		assertThat(vault.calls).containsExactly("POST /v1/ssh-session/sign/session");
		assertThat(vault.lastPublicKeyLine).startsWith("ecdsa-sha2-nistp256 ").doesNotContain("PRIVATE");
		assertThat(SshEcdsaPublicKeys.parseAuthorizedKey(vault.lastPublicKeyLine).getW()).isEqualTo(subject.getW());
		VaultSshEngine.SignRequest request = vault.lastRequest;
		assertThat(request.certType()).isEqualTo(CertType.USER);
		assertThat(request.keyId()).isEqualTo("0b9c6a51-2f4e-4c55-9d1e-7a3f0c2e8b10+alice@corp");
		assertThat(request.validPrincipals()).containsExactly("deploy");
		assertThat(request.ttlSeconds()).isEqualTo(CertificateProfiles.DEFAULT_TTL.toSeconds());
		assertThat(request.extensions()).containsExactlyInAnyOrder("permit-pty", "permit-port-forwarding");
		assertThat(request.criticalOptions()).as("no source-address, no critical option at all").isEmpty();
	}

	@Test
	void returnsTheVaultCertificateWithItsOwnSerialAndValidity() {
		OpenSshCertificate certificate = sign(innerLeg(Set.of("shell")));

		assertThat(certificate.keyType()).isEqualTo(CaKeyType.ECDSA_NISTP256);
		assertThat(certificate.keyId()).isEqualTo("0b9c6a51-2f4e-4c55-9d1e-7a3f0c2e8b10+alice@corp");
		assertThat(certificate.validAfter()).isEqualTo(NOW.minusSeconds(120));
		assertThat(certificate.validBefore()).isEqualTo(NOW.plusSeconds(300));
		assertThat(certificate.serial()).isEqualTo(new SshReader(skipToSerial(certificate.blob())).readUint64());
		// The line is rebuilt from the checked bytes in the shape every backend
		// returns.
		assertThat(certificate.certificateLine()).isEqualTo("ecdsa-sha2-nistp256-cert-v01@openssh.com "
				+ certificate.base64() + " 0b9c6a51-2f4e-4c55-9d1e-7a3f0c2e8b10+alice@corp");
	}

	@Test
	void theCaPublicKeyIsThePinnedOneAndReadingItNeverCallsVault() {
		VaultCaCertSigner signer = signer();

		assertThat(signer.caPublicKeyBlob())
				.isEqualTo(SshEcdsaPublicKeys.encode(vault.caPublicKey(), CaKeyType.ECDSA_NISTP256));
		assertThat(signer.caAuthorizedKey("session-ca")).startsWith("ecdsa-sha2-nistp256 ").endsWith(" session-ca");
		assertThat(signer.capabilities().supports("ecdsa-p256")).isTrue();
		assertThat(signer.capabilities().supports("ecdsa-p384")).isFalse();
		assertThat(vault.calls).isEmpty();
	}

	@Test
	void aRoleThatAddsDefaultExtensionsToAnExtensionlessGrantIsRefused() {
		vault.defaultExtensions = Map.of("permit-pty", "", "permit-agent-forwarding", "");

		assertThat(refused(innerLeg(Set.of("exec"))).getMessage()).contains("default_extensions");
	}

	@Test
	void aRoleThatReplacesTheKeyIdIsRefused() {
		vault.allowUserKeyIds = false;

		assertThat(refused(innerLeg(Set.of("shell"))).getMessage()).contains("allow_user_key_ids=true");
	}

	@Test
	void aRoleThatAddsDefaultCriticalOptionsIsRefused() {
		vault.defaultCriticalOptions = Map.of("force-command", "/bin/true");

		assertThat(refused(innerLeg(Set.of("shell"))).getMessage()).contains("default_critical_options");
	}

	@ParameterizedTest
	@ValueSource(longs = {0, 30, 59, 301, 3600})
	void aBackdateOutsideOneToFiveMinutesIsRefused(long seconds) {
		vault.notBeforeDuration = Duration.ofSeconds(seconds);

		assertThat(refused(innerLeg(Set.of("shell"))).getMessage()).contains("back-dated " + seconds + "s")
				.contains("not_before_duration");
	}

	@ParameterizedTest
	@ValueSource(longs = {60, 120, 300})
	void aBackdateWithinOneToFiveMinutesIsAccepted(long seconds) {
		vault.notBeforeDuration = Duration.ofSeconds(seconds);

		assertThat(sign(innerLeg(Set.of("shell"))).validAfter()).isEqualTo(NOW.minusSeconds(seconds));
	}

	@ParameterizedTest
	@ValueSource(longs = {-120, -31, 32, 600})
	void aVaultClockOutsideTheSkewBoundIsRefused(long offsetSeconds) {
		vault.clock = Clock.fixed(NOW.plusSeconds(offsetSeconds), ZoneOffset.UTC);

		assertThat(refused(innerLeg(Set.of("shell"))).getMessage()).contains("clock");
	}

	@ParameterizedTest
	@ValueSource(longs = {-30, -1, 1, 30})
	void aVaultClockWithinTheSkewBoundIsAccepted(long offsetSeconds) {
		vault.clock = Clock.fixed(NOW.plusSeconds(offsetSeconds), ZoneOffset.UTC);

		assertThat(sign(innerLeg(Set.of("shell"))).validBefore()).isEqualTo(NOW.plusSeconds(300 + offsetSeconds));
	}

	/**
	 * The mount's CA key was replaced in Vault after adoption: the certificate is
	 * validly signed, by a key no node trusts.
	 */
	@Test
	void aCertificateSignedByAnyKeyButThePinnedOneIsRefused() {
		vault.signWith = FakeVaultSshEngine.p256();

		assertThat(refused(innerLeg(Set.of("shell"))).getMessage())
				.contains("signed by a CA key other than the one pinned");
	}

	/**
	 * Signed by the pinned key but naming another as its CA: a node checks the
	 * signature against the key the certificate names, so it would refuse it.
	 */
	@Test
	void aCertificateNamingAnotherCaKeyIsRefusedEvenWhenThePinnedKeySignedIt() {
		vault.nameCaKey = (ECPublicKey) FakeVaultSshEngine.p256().getPublic();

		assertThat(refused(innerLeg(Set.of("shell"))).getMessage())
				.contains("signed by a CA key other than the one pinned");
	}

	@Test
	void aCertificateForADifferentSubjectKeyIsRefused() {
		vault.certifyInstead = (ECPublicKey) FakeVaultSshEngine.p256().getPublic();

		assertThat(refused(innerLeg(Set.of("shell"))).getMessage()).contains("different public key");
	}

	@Test
	void aHostCertificateWhereAUserCertificateWasRequestedIsRefused() {
		vault.typeOverride = CertType.HOST;

		assertThat(refused(innerLeg(Set.of("shell"))).getMessage()).contains("not a user certificate");
	}

	@Test
	void principalsOtherThanTheRequestedOnesAreRefused() {
		vault.principalsOverride = principals -> {
			List<String> widened = new ArrayList<>(principals);
			widened.add("root");
			return widened;
		};

		assertThat(refused(innerLeg(Set.of("shell"))).getMessage()).contains("principals");
	}

	@Test
	void principalsComeBackSortedAndThatIsNotAMismatch() {
		CertificateParameters host = CertificateProfiles.gatewayHostCert("gw-1", List.of("z.example", "a.example"),
				NOW.minusSeconds(120), NOW.plusSeconds(3600), 9L);

		OpenSshCertificate certificate = sign(host);

		assertThat(vault.lastRequest.certType()).isEqualTo(CertType.HOST);
		assertThat(vault.lastRequest.validPrincipals()).containsExactly("z.example", "a.example");
		assertThat(certificate.keyId()).isEqualTo("gateway-host:gw-1");
	}

	@Test
	void aCorruptedSignatureIsRefused() {
		vault.tamper = blob -> {
			byte[] copy = blob.clone();
			copy[copy.length - 1] ^= 0x01;
			return copy;
		};

		assertThat(refused(innerLeg(Set.of("shell"))).getMessage()).contains("does not verify");
	}

	@Test
	void trailingBytesAreRefused() {
		vault.tamper = blob -> Arrays.copyOf(blob, blob.length + 4);

		assertThat(refused(innerLeg(Set.of("shell"))).getMessage()).contains("trailing");
	}

	@ParameterizedTest
	@ValueSource(strings = {"", "garbage", "ssh-ed25519-cert-v01@openssh.com AAAA",
			"ecdsa-sha2-nistp256-cert-v01@openssh.com !!notbase64!!", "ecdsa-sha2-nistp256-cert-v01@openssh.com AAAA"})
	void somethingThatIsNotAP256CertificateIsRefused(String line) {
		vault.lineOverride = line;

		refused(innerLeg(Set.of("shell")));
	}

	@Test
	void aVaultFailureIsASigningFailureWhoseMessageCarriesNoVaultText() {
		vault.failure = new VaultSshException(VaultSshException.Kind.UNAVAILABLE, 503,
				"POST /v1/ssh-session/sign/session returned HTTP 503: text-the-server-wrote");

		VaultSigningException refused = refused(innerLeg(Set.of("shell")));

		assertThat(refused).isInstanceOf(CaSigningFailedException.class);
		assertThat(refused.getMessage()).contains("ssh-session/roles/session").contains("sealed or unavailable")
				.doesNotContain("text-the-server-wrote");
		assertThat(refused.getCause()).isSameAs(vault.failure);
	}

	/**
	 * Sealed, unreachable, slow, TLS-failing or failing Vault is an outage the
	 * Gateway fails over and retries; a refusal or a certificate that fails a check
	 * is not.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"UNREACHABLE", "TIMEOUT", "TLS", "UNAVAILABLE", "SERVER_ERROR"})
	void anOutageIsRetryable(String kind) {
		vault.failure = new VaultSshException(VaultSshException.Kind.valueOf(kind), -1, "outage");

		assertThat(refused(innerLeg(Set.of("shell"))).retryable()).as(kind).isTrue();
	}

	@ParameterizedTest
	@ValueSource(strings = {"PERMISSION_DENIED", "REJECTED", "REDIRECTED", "MALFORMED_RESPONSE",
			"CREDENTIALS_UNAVAILABLE"})
	void aRefusalIsNotRetryable(String kind) {
		vault.failure = new VaultSshException(VaultSshException.Kind.valueOf(kind), 400, "refused");

		assertThat(refused(innerLeg(Set.of("shell"))).retryable()).as(kind).isFalse();
	}

	@Test
	void aCertificateThatFailsACheckIsNotRetryable() {
		vault.defaultExtensions = Map.of("permit-agent-forwarding", "");

		assertThat(refused(innerLeg(Set.of("exec"))).retryable()).isFalse();
	}

	@Test
	void aPrincipalWithACommaIsRefusedBeforeVaultIsCalled() {
		CertificateParameters params = CertificateProfiles.innerLegSessionCert("s", "alice", "deploy,root", null,
				Set.of("shell"), 1L, NOW);

		assertThat(refused(params).getMessage()).contains("comma");
		assertThat(vault.calls).isEmpty();
	}

	@Test
	void aRequestWhoseValidityHasEndedIsRefusedBeforeVaultIsCalled() {
		CertificateParameters params = CertificateProfiles.innerLegSessionCert("s", "alice", "deploy", null,
				Set.of("shell"), 1L, NOW.minus(Duration.ofMinutes(10)));

		assertThat(refused(params).getMessage()).contains("already ended");
		assertThat(vault.calls).isEmpty();
	}

	@Test
	void aSubjectKeyOnAnotherCurveIsRefusedBeforeVaultIsCalled() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp384r1"));
		ECPublicKey p384 = (ECPublicKey) generator.generateKeyPair().getPublic();

		assertThatThrownBy(() -> signer().signCertificate(new CertificateRequest(p384, innerLeg(Set.of("shell")))))
				.isInstanceOf(IllegalArgumentException.class);
		assertThat(vault.calls).isEmpty();
	}

	@Test
	void thereIsNoRawSignPrimitive() {
		assertThatThrownBy(() -> signer().rawSign(new byte[]{1})).isInstanceOf(UnsupportedOperationException.class);
	}

	private static byte[] skipToSerial(byte[] blob) {
		SshReader reader = new SshReader(blob);
		reader.readString();
		reader.readString();
		reader.readString();
		reader.readString();
		return Arrays.copyOfRange(blob, reader.position(), blob.length);
	}
}
