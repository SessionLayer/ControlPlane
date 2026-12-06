package io.sessionlayer.controlplane.ca.backend.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.ca.CaBackendCapabilities;
import io.sessionlayer.controlplane.ca.CaKeyProvisioner;
import io.sessionlayer.controlplane.ca.CaKeyProvisioner.KeyRefused;
import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterial;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Adoption verifies an operator-owned mount and role and pins the CA key the
 * role signs with. It refuses, before anything is written, a role whose
 * settings would make Vault produce certificates outside the profile for the CA
 * kind - and, for the user-facing CA, a role that would let its users pick
 * their own identity.
 */
class VaultSshCaProvisionerTest {

	private static final String REFERENCE = "ssh-session/roles/session";

	private final FakeVaultSshEngine vault = new FakeVaultSshEngine();

	private VaultSshCaProvisioner provisioner() {
		VaultSshSignerFactory factory = mock(VaultSshSignerFactory.class);
		when(factory.engine()).thenReturn(vault);
		return new VaultSshCaProvisioner(factory);
	}

	private CaKeyProvisioner.Provisioned provision(String kind, String reference, String algorithm) {
		return provisioner()
				.provision(new CaKeyProvisioner.Request(kind, kind + "-ca-2", "incoming", reference, algorithm));
	}

	private KeyRefused refused(String kind) {
		KeyRefused refused = catchThrowableOfType(KeyRefused.class, () -> provision(kind, REFERENCE, "ecdsa-p256"));
		assertThat(refused).as("adoption must be refused").isNotNull();
		return refused;
	}

	private static VaultSshRole role(boolean users, boolean hosts, boolean userKeyIds, long notBefore,
			Map<String, String> defaultExtensions) {
		return new VaultSshRole("ca", users, hosts, userKeyIds, Duration.ofSeconds(notBefore), Duration.ZERO,
				defaultExtensions, Map.of(), null);
	}

	@Test
	void verifiesTheRoleThenPinsTheMountsCaKeyAndWritesNoPrivateMaterial() {
		CaKeyProvisioner.Provisioned provisioned = provision("session", REFERENCE, "ecdsa-p256");

		assertThat(vault.calls).containsExactly("GET /v1/ssh-session/roles/session", "GET /v1/ssh-session/config/ca");
		assertThat(provisioned.config().backend()).isEqualTo("vault");
		assertThat(provisioned.config().keyReference()).isEqualTo(REFERENCE);
		assertThat(provisioned.config().rotationState()).isEqualTo("incoming");
		CaKeyMaterial material = provisioned.material();
		assertThat(material.keyLocation()).isEqualTo(CaKeyMaterial.EXTERNAL);
		assertThat(material.wrappedKey()).isNull();
		assertThat(material.publicKey()).isEqualTo(vault.caPublicKey().getEncoded());
		assertThat(material.keyType()).isEqualTo("ecdsa-sha2-nistp256");
	}

	/**
	 * An OpenBao role pinned to an issuer signs with that issuer's key, which
	 * {@code config/ca} (the mount's default issuer) does not report.
	 */
	@Test
	void aRolePinnedToAnIssuerHasThatIssuersKeyPinned() {
		ECPublicKey issuerKey = (ECPublicKey) FakeVaultSshEngine.p256().getPublic();
		vault.issuerKeys.put("second", SshEcdsaPublicKeys.toAuthorizedKey(issuerKey, CaKeyType.ECDSA_NISTP256, null));
		vault.role = new VaultSshRole("ca", true, false, true, Duration.ofSeconds(120), Duration.ZERO, Map.of(),
				Map.of(), "second");

		CaKeyProvisioner.Provisioned provisioned = provision("session", REFERENCE, "ecdsa-p256");

		assertThat(vault.calls).containsExactly("GET /v1/ssh-session/roles/session",
				"GET /v1/ssh-session/issuer/second");
		assertThat(provisioned.material().publicKey()).isEqualTo(issuerKey.getEncoded());
	}

	@ParameterizedTest
	@ValueSource(strings = {"default", ""})
	void aRoleOnTheDefaultIssuerReadsTheMountsKey(String issuerRef) {
		vault.role = new VaultSshRole("ca", true, false, true, Duration.ofSeconds(120), Duration.ZERO, Map.of(),
				Map.of(), issuerRef);

		provision("session", REFERENCE, "ecdsa-p256");

		assertThat(vault.calls).contains("GET /v1/ssh-session/config/ca");
	}

	@ParameterizedTest
	@ValueSource(strings = {"ecdsa-p384", "ecdsa-p521", "ed25519", "rsa-4096"})
	void anAlgorithmTheBackendCannotProduceIsRefusedBeforeVaultIsAsked(String algorithm) {
		catchThrowableOfType(CaBackendCapabilities.AlgorithmNotSupported.class,
				() -> provision("session", REFERENCE, algorithm));

		assertThat(vault.calls).isEmpty();
	}

	@Test
	void aMountWhoseCaIsP384IsRefused() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec("secp384r1"));
		vault.caKeyLineOverride = SshEcdsaPublicKeys
				.toAuthorizedKey((ECPublicKey) generator.generateKeyPair().getPublic(), CaKeyType.ECDSA_NISTP384, null);

		assertThat(refused("session").getMessage()).contains("ecdsa-sha2-nistp384").contains("key_bits=256");
	}

	@Test
	void aMountWhoseCaIsRsaIsRefused() {
		vault.caKeyLineOverride = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC";

		assertThat(refused("session").getMessage()).contains("ssh-rsa").contains("key_type=ec");
	}

	@Test
	void anOtpRoleIsRefused() {
		vault.role = new VaultSshRole("otp", true, false, true, Duration.ofSeconds(120), Duration.ZERO, Map.of(),
				Map.of(), null);

		assertThat(refused("session").getMessage()).contains("key_type=ca");
	}

	@Test
	void aSessionRoleThatDoesNotHonourTheControlPlanesKeyIdIsRefused() {
		vault.role = role(true, false, false, 120, Map.of());

		assertThat(refused("session").getMessage()).contains("allow_user_key_ids=true");
	}

	@Test
	void aSessionRoleThatCannotSignUserCertificatesIsRefused() {
		vault.role = role(false, true, true, 120, Map.of());

		assertThat(refused("session").getMessage()).contains("allow_user_certificates=true");
	}

	/** 30 s is Vault's default {@code not_before_duration}. */
	@ParameterizedTest
	@ValueSource(longs = {0, 30, 59, 301})
	void aSessionRoleThatBackdatesOutsideOneToFiveMinutesIsRefused(long notBefore) {
		vault.role = role(true, false, true, notBefore, Map.of());

		assertThat(refused("session").getMessage()).contains("not_before_duration=" + notBefore + "s");
	}

	@Test
	void aSessionRoleWithDefaultExtensionsIsRefused() {
		vault.role = role(true, false, true, 120, Map.of("permit-pty", ""));

		assertThat(refused("session").getMessage()).contains("default_extensions");
	}

	@Test
	void aSessionRoleWithDefaultCriticalOptionsIsRefused() {
		vault.role = new VaultSshRole("ca", true, false, true, Duration.ofSeconds(120), Duration.ZERO, Map.of(),
				Map.of("force-command", "/bin/true"), null);

		assertThat(refused("session").getMessage()).contains("default_critical_options");
	}

	@Test
	void aSessionRoleWhoseMaxTtlIsBelowTheInnerLegTtlIsRefused() {
		vault.role = new VaultSshRole("ca", true, false, true, Duration.ofSeconds(120), Duration.ofSeconds(120),
				Map.of(), Map.of(), null);

		assertThat(refused("session").getMessage()).contains("max_ttl");
	}

	@Test
	void aHostRoleMustSignHostCertificates() {
		vault.role = role(true, false, true, 120, Map.of());
		assertThat(refused("host").getMessage()).contains("allow_host_certificates=true");

		vault.role = role(false, true, true, 120, Map.of());
		assertThat(provision("host", "ssh-host/roles/gateway-host", "ecdsa-p256").config().caKind()).isEqualTo("host");
	}

	/**
	 * The user-certificate resolver takes the certificate's key id as the
	 * SessionLayer identity, so a user-facing role that lets the requester choose
	 * the key id lets any user claim any identity.
	 */
	@Test
	void aUserFacingRoleThatLetsTheRequesterChooseTheKeyIdIsRefused() {
		vault.role = role(true, false, true, 120, Map.of());

		assertThat(refused("user").getMessage()).contains("allow_user_key_ids=true").contains("any identity");
	}

	@Test
	void aUserFacingRoleKeyedByTheVaultIdentityIsAdopted() {
		// The user role is the operator's to shape (TTL, defaults, templated
		// principals); the Control Plane only requires that it sign user
		// certificates and not let the requester set the key id.
		vault.role = new VaultSshRole("ca", true, false, false, Duration.ofSeconds(30), Duration.ofHours(8),
				Map.of("permit-pty", ""), Map.of(), null);

		assertThat(provision("user", "ssh-users/roles/users", "ecdsa-p256").config().caKind()).isEqualTo("user");
	}

	@Test
	void aVaultFailureIsARefusalNamingTheRemedyAndCarryingNoVaultText() {
		vault.failure = new VaultSshException(VaultSshException.Kind.PERMISSION_DENIED, 403,
				"GET /v1/ssh-session/roles/session returned HTTP 403: permission denied");

		KeyRefused refused = refused("session");

		assertThat(refused.getMessage()).contains("permission denied - the Control Plane's Vault policy needs read")
				.doesNotContain("HTTP 403:");
		assertThat(refused.getCause()).isSameAs(vault.failure);
	}

	@Test
	void aMalformedKeyReferenceIsRefusedBeforeVaultIsAsked() {
		catchThrowableOfType(VaultSshKeyReference.InvalidKeyReference.class,
				() -> provision("session", "ssh-session/sign/session", "ecdsa-p256"));

		assertThat(vault.calls).isEmpty();
	}
}
