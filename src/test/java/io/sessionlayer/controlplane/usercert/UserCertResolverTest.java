package io.sessionlayer.controlplane.usercert;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.CaRotationService;
import io.sessionlayer.controlplane.ca.CaRotationService.TrustedCa;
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
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import reactor.core.publisher.Mono;

/**
 * A certificate chaining to a Vault-backed or external user-facing CA resolves
 * to the identity that backend's key-id pattern captures, never to the key id
 * itself; a key id the pattern does not admit, or one that names no one,
 * resolves to nothing. Certificates from the backends the Control Plane signs
 * with itself keep the key id as identity.
 */
class UserCertResolverTest {

	private final KeyPair vaultCa = p256();
	private final KeyPair localCa = p256();
	private final KeyPair externalCa = p256();
	private final CaRotationService rotation = mock(CaRotationService.class);
	private final AuditEventStore audit = mock(AuditEventStore.class);

	@BeforeEach
	void trust() {
		when(rotation.trustedCas("user")).thenReturn(Mono.just(List.of(
				new TrustedCa(SshEcdsaPublicKeys.toAuthorizedKey((ECPublicKey) vaultCa.getPublic(),
						CaKeyType.ECDSA_NISTP256, "user-vault"), "vault"),
				new TrustedCa(SshEcdsaPublicKeys.toAuthorizedKey((ECPublicKey) localCa.getPublic(),
						CaKeyType.ECDSA_NISTP256, "user-local"), "local"),
				new TrustedCa(SshEcdsaPublicKeys.toAuthorizedKey((ECPublicKey) externalCa.getPublic(),
						CaKeyType.ECDSA_NISTP256, "user-external"), "external"))));
		when(audit.record(any(), any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
	}

	private UserCertResolver resolver(String pattern) {
		return resolver(pattern, "^([^@\\s]+@corp\\.example)$");
	}

	private UserCertResolver resolver(String vaultPattern, String externalPattern) {
		UserCertKeyIds keyIds = new UserCertKeyIds(KeyIdMapping.of(KeyIdMapping.Source.VAULT, vaultPattern, ""),
				KeyIdMapping.of(KeyIdMapping.Source.EXTERNAL, externalPattern, ""));
		return new UserCertResolver(rotation, audit, keyIds, IdentityMatching.EMAIL);
	}

	@Test
	void aVaultIssuedCertificateResolvesToTheCapturedIdentity() {
		UserCertResolver.Resolved resolved = resolver("^oidc-(.+)$")
				.resolve(certificate(vaultCa, "oidc-alice@corp"), "10.0.0.1").block();

		assertThat(resolved).isNotNull();
		assertThat(resolved.identity()).isEqualTo("alice@corp");
		assertThat(resolved.principals()).containsExactly("deploy");
	}

	/** Every holder of one AppRole signs with the key id {@code approle}. */
	@Test
	void aSharedAppRoleKeyIdIsRefusedEvenUnderAPatternThatAdmitsIt() {
		assertThat(resolver("^(.+)$").resolve(certificate(vaultCa, "approle"), "10.0.0.1").block()).isNull();
		verify(audit).record(eq("system"), any(), eq("usercert.resolve"), eq("denied"), any(), any(),
				eq(Map.of("reason", "vault_key_id_generic", "source_ip", "10.0.0.1")));
	}

	@ParameterizedTest
	@ValueSource(strings = {"userpass-alice", "token-oidc-alice", "alice@corp",
			"vault-userpass-alice-9af82eb5a81d398391ab3c2d1df4ff37246a853c6dc1cec073c8d371be8cd7d0"})
	void aVaultIssuedKeyIdThePatternDoesNotAdmitResolvesToNothing(String keyId) {
		assertThat(resolver("^oidc-(.+)$").resolve(certificate(vaultCa, keyId), "10.0.0.1").block()).isNull();
	}

	@Test
	void withNoPatternAVaultIssuedCertificateResolvesToNothing() {
		assertThat(resolver(null).resolve(certificate(vaultCa, "oidc-alice@corp"), "10.0.0.1").block()).isNull();
		verify(audit).record(eq("system"), any(), eq("usercert.resolve"), eq("denied"), any(), any(),
				eq(Map.of("reason", "vault_key_id_pattern_unset", "source_ip", "10.0.0.1")));
	}

	@Test
	void aCertificateFromAnotherBackendKeepsItsKeyIdAsIdentity() {
		UserCertResolver.Resolved resolved = resolver("^oidc-(.+)$")
				.resolve(certificate(localCa, "heidi@corp"), "10.0.0.1").block();

		assertThat(resolved.identity()).isEqualTo("heidi@corp");
	}

	/**
	 * A key id is held to the sign-in rules: KELVIN SIGN would fold to kate's
	 * address, so the certificate resolves to no one, whichever CA signed it.
	 */
	@Test
	void aKeyIdThatCouldPassForAnotherAddressResolvesToNothing() {
		assertThat(resolver("^oidc-(.+)$").resolve(certificate(localCa, "\u212Aate@corp.example"), "10.0.0.1").block())
				.isNull();
		assertThat(resolver("^oidc-(.+)$").resolve(certificate(vaultCa, "oidc-\u212Aate@corp.example"), "10.0.0.1")
				.block()).isNull();
		verify(audit, times(2)).record(eq("system"), any(), eq("usercert.resolve"), eq("denied"), any(), any(),
				eq(Map.of("reason", "identity_not_accepted", "source_ip", "10.0.0.1")));
	}

	/**
	 * A user signs a Vault certificate for themselves, so its capture names a
	 * person, never a service account; an operator's own CA may name one, spelled
	 * {@code sa:<name>}.
	 */
	@Test
	void onlyAnOperatorCaMayNameAServiceAccount() {
		assertThat(resolver("^oidc-(.+)$").resolve(certificate(vaultCa, "oidc-sa:deploy-bot@corp.example"), "10.0.0.1")
				.block()).isNull();
		verify(audit).record(eq("system"), any(), eq("usercert.resolve"), eq("denied"), any(), any(),
				eq(Map.of("reason", "service_account_not_allowed", "source_ip", "10.0.0.1")));

		assertThat(
				resolver("^oidc-(.+)$").resolve(certificate(localCa, "sa:deploy-bot"), "10.0.0.1").block().identity())
				.isEqualTo("sa:deploy-bot");
		assertThat(resolver("^oidc-(.+)$").resolve(certificate(localCa, "SA:deploy-bot"), "10.0.0.1").block()).isNull();
	}

	@Test
	void anExternalCasCertificateResolvesToTheCaptureOfTheExternalPattern() {
		UserCertResolver.Resolved resolved = resolver("^oidc-(.+)$")
				.resolve(certificate(externalCa, "erin@corp.example"), "10.0.0.1").block();

		assertThat(resolved).isNotNull();
		assertThat(resolved.identity()).isEqualTo("erin@corp.example");
		assertThat(resolved.principals()).containsExactly("deploy");
	}

	/**
	 * Each backend's key ids go through its own pattern: the Vault pattern admits
	 * nothing an external CA signed, and the reverse.
	 */
	@Test
	void anExternalCasKeyIdIsNeverReadThroughTheVaultPattern() {
		assertThat(resolver("^oidc-(.+)$").resolve(certificate(externalCa, "oidc-alice@corp"), "10.0.0.1").block())
				.isNull();
		verify(audit).record(eq("system"), any(), eq("usercert.resolve"), eq("denied"), any(), any(),
				eq(Map.of("reason", "external_key_id_unmapped", "source_ip", "10.0.0.1")));

		assertThat(resolver("^oidc-(.+)$").resolve(certificate(vaultCa, "erin@corp.example"), "10.0.0.1").block())
				.isNull();
	}

	@Test
	void withNoExternalPatternAnExternalCasCertificateResolvesToNothing() {
		assertThat(
				resolver("^oidc-(.+)$", null).resolve(certificate(externalCa, "erin@corp.example"), "10.0.0.1").block())
				.isNull();
		verify(audit).record(eq("system"), any(), eq("usercert.resolve"), eq("denied"), any(), any(),
				eq(Map.of("reason", "external_key_id_pattern_unset", "source_ip", "10.0.0.1")));
	}

	/**
	 * The operator does not run an external CA through the Control Plane, so its
	 * certificates name people: a service-account capture or a look-alike address
	 * resolves to nothing, as for Vault.
	 */
	@Test
	void anExternalCaMayNotNameAServiceAccountOrALookAlikeAddress() {
		UserCertResolver permissive = resolver("^oidc-(.+)$", "^cert-(.+)$");

		assertThat(permissive.resolve(certificate(externalCa, "cert-sa:deploy-bot"), "10.0.0.1").block()).isNull();
		verify(audit).record(eq("system"), any(), eq("usercert.resolve"), eq("denied"), any(), any(),
				eq(Map.of("reason", "service_account_not_allowed", "source_ip", "10.0.0.1")));
		assertThat(permissive.resolve(certificate(externalCa, "cert-\u212Aate@corp.example"), "10.0.0.1").block())
				.isNull();
		verify(audit).record(eq("system"), any(), eq("usercert.resolve"), eq("denied"), any(), any(),
				eq(Map.of("reason", "identity_not_accepted", "source_ip", "10.0.0.1")));
	}

	/**
	 * A permissive pattern can capture whatever the outside CA put in the key id. A
	 * control, format, bidi or compatibility code point is refused in any mapped
	 * identity, email-shaped or not, so it never reaches a decision or the audit
	 * log; an operator's own CA is held to the sign-in rules at authorization.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"cert-ops\u0007bell", "cert-ops\u202Eevil", "cert-ops\u200Bzw", "cert-ops\u00ADshy",
			"cert-ops team", "cert-\uFF4Fps"})
	void aMappedIdentityWithACodePointNoIdentifierMayHoldIsRefused(String keyId) {
		UserCertResolver permissive = resolver("^cert-(.+)$", "^cert-(.+)$");

		assertThat(permissive.resolve(certificate(externalCa, keyId), "10.0.0.1").block()).as(keyId).isNull();
		assertThat(permissive.resolve(certificate(vaultCa, keyId), "10.0.0.1").block()).as(keyId).isNull();
		verify(audit, times(2)).record(eq("system"), any(), eq("usercert.resolve"), eq("denied"), any(), any(),
				eq(Map.of("reason", "identity_not_accepted", "source_ip", "10.0.0.1")));
	}

	@Test
	void aMappedPlainIdentifierStillResolves() {
		assertThat(resolver("^cert-(.+)$", "^cert-(.+)$")
				.resolve(certificate(externalCa, "cert-ops-team_2"), "10.0.0.1").block().identity())
				.isEqualTo("ops-team_2");
	}

	private static byte[] certificate(KeyPair ca, String keyId) {
		CertificateParameters params = new CertificateParameters(1L, CertType.USER, keyId, List.of("deploy"),
				Instant.now().minusSeconds(60), Instant.now().plusSeconds(600), null, null);
		return new RawSignerCertSigner(new KeyPairBackend(ca))
				.signCertificate(new CertificateRequest((ECPublicKey) p256().getPublic(), params)).blob();
	}

	private static KeyPair p256() {
		try {
			KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
			generator.initialize(new ECGenParameterSpec("secp256r1"));
			return generator.generateKeyPair();
		} catch (Exception e) {
			throw new IllegalStateException(e);
		}
	}

	private record KeyPairBackend(KeyPair keyPair) implements SignerBackend {

		@Override
		public CaKeyType keyType() {
			return CaKeyType.ECDSA_NISTP256;
		}

		@Override
		public ECPublicKey publicKey() {
			return (ECPublicKey) keyPair.getPublic();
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
