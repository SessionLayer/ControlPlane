package io.sessionlayer.controlplane.ca.backend.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.ca.CaBackendCapabilities;
import io.sessionlayer.controlplane.ca.CaKeyClaims;
import io.sessionlayer.controlplane.ca.CaKeyProvisioner;
import io.sessionlayer.controlplane.ca.CaKeyProvisioner.KeyRefused;
import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterial;
import io.sessionlayer.controlplane.usercert.KeyIdMapping;
import io.sessionlayer.controlplane.usercert.UserCertKeyIds;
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
 * their own identity, give them no identity at all, or move them onto another
 * issuer's key.
 */
class VaultSshCaProvisionerTest {

	private static final String REFERENCE = "ssh-session/roles/session";
	private static final String USERS = "ssh-users/roles/users";
	private static final String ISSUER_ID = "10e51203-2eaa-bbac-c1ca-cbc947dd0fb2";

	private final FakeVaultSshEngine vault = new FakeVaultSshEngine();
	private String keyIdPattern = "^oidc-(.+)$";

	private VaultSshCaProvisioner provisioner() {
		return provisioner(null);
	}

	private VaultSshCaProvisioner provisioner(String namespace) {
		VaultSshSignerFactory factory = mock(VaultSshSignerFactory.class);
		when(factory.engine()).thenReturn(vault);
		when(factory.namespace()).thenReturn(namespace);
		VaultSshProperties.UserCert userCert = new VaultSshProperties.UserCert();
		userCert.setKeyIdPattern(keyIdPattern);
		return new VaultSshCaProvisioner(factory,
				new UserCertKeyIds(KeyIdMapping.of(KeyIdMapping.Source.VAULT, userCert.getKeyIdPattern(), ""),
						KeyIdMapping.of(KeyIdMapping.Source.EXTERNAL, null, "")));
	}

	private CaKeyProvisioner.Provisioned provision(String kind, String reference, String algorithm) {
		return provisioner()
				.provision(new CaKeyProvisioner.Request(kind, kind + "-ca-2", "incoming", reference, algorithm));
	}

	private KeyRefused refused(String kind, String reference) {
		KeyRefused refused = catchThrowableOfType(KeyRefused.class, () -> provision(kind, reference, "ecdsa-p256"));
		assertThat(refused).as("adoption must be refused").isNotNull();
		return refused;
	}

	private KeyRefused refused(String kind) {
		return refused(kind, REFERENCE);
	}

	private static VaultSshRole role(boolean users, boolean hosts, boolean userKeyIds, long notBefore,
			Map<String, String> defaultExtensions) {
		return new VaultSshRole("ca", users, hosts, userKeyIds, Duration.ofSeconds(notBefore), Duration.ZERO,
				defaultExtensions, Map.of(), null, "");
	}

	/** A user-facing role as documented, on a server with one key per mount. */
	private static VaultSshRole userRole(String issuerRef) {
		return new VaultSshRole("ca", true, false, false, Duration.ofSeconds(30), Duration.ofHours(8),
				Map.of("permit-pty", ""), Map.of(), issuerRef, "{{token_display_name}}");
	}

	private void issuer(String ref, String id, ECPublicKey key) {
		vault.issuers.put(ref,
				new String[]{id, SshEcdsaPublicKeys.toAuthorizedKey(key, CaKeyType.ECDSA_NISTP256, null)});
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

	@Test
	void theKeyContainerOfAVaultCaIsItsMount() {
		assertThat(provisioner().keyContainer("teams/a/ssh/roles/session")).contains("Vault mount 'teams/a/ssh'");
	}

	/**
	 * A namespace can be given in the header or as a path prefix: mount {@code ssh}
	 * in namespace {@code ns1} and mount {@code ns1/ssh} with none are one mount
	 * with one key on OpenBao, so they must be one claim - or a mount retired from
	 * one kind could be adopted for another under its other name.
	 */
	@Test
	void aMountNamedThroughTheNamespaceAndThroughItsPathIsOneContainer() {
		String throughNamespace = provisioner("ns1").keyContainer("ssh/roles/session").orElseThrow();
		String throughPath = provisioner(null).keyContainer("ns1/ssh/roles/users").orElseThrow();

		assertThat(throughNamespace).isEqualTo(throughPath).isEqualTo("Vault mount 'ns1/ssh'");
		assertThat(CaKeyClaims.containerClaim("vault", throughNamespace))
				.isEqualTo(CaKeyClaims.containerClaim("vault", throughPath));
		assertThat(provisioner("team/a").keyContainer("ssh/roles/session"))
				.isEqualTo(provisioner("team").keyContainer("a/ssh/roles/session"))
				.isEqualTo(provisioner(null).keyContainer("team/a/ssh/roles/session"));
	}

	/**
	 * {@code root} is the root namespace itself; a namespace cannot be named that.
	 */
	@Test
	void theRootNamespaceAddsNothingToTheContainer() {
		assertThat(provisioner("root").keyContainer("ssh/roles/session"))
				.isEqualTo(provisioner(null).keyContainer("ssh/roles/users")).contains("Vault mount 'ssh'");
		assertThat(provisioner("root/ns1").keyContainer("ssh/roles/session"))
				.isEqualTo(provisioner("ns1").keyContainer("ssh/roles/session"));
	}

	@Test
	void theSameMountPathInDifferentNamespacesIsADifferentContainer() {
		assertThat(provisioner("ns1").keyContainer("ssh/roles/session"))
				.isNotEqualTo(provisioner("ns2").keyContainer("ssh/roles/session"))
				.isNotEqualTo(provisioner(null).keyContainer("ssh/roles/session"));
	}

	/**
	 * An OpenBao role pinned to an issuer signs with that issuer's key, which
	 * {@code config/ca} (the mount's default issuer) does not report.
	 */
	@Test
	void aRolePinnedToAnIssuerHasThatIssuersKeyPinned() {
		ECPublicKey issuerKey = (ECPublicKey) FakeVaultSshEngine.p256().getPublic();
		issuer("second", ISSUER_ID, issuerKey);
		vault.role = new VaultSshRole("ca", true, false, true, Duration.ofSeconds(120), Duration.ZERO, Map.of(),
				Map.of(), "second", "");

		CaKeyProvisioner.Provisioned provisioned = provision("session", REFERENCE, "ecdsa-p256");

		assertThat(vault.calls).containsExactly("GET /v1/ssh-session/roles/session",
				"GET /v1/ssh-session/issuer/second");
		assertThat(provisioned.material().publicKey()).isEqualTo(issuerKey.getEncoded());
	}

	@ParameterizedTest
	@ValueSource(strings = {"default", ""})
	void aRoleOnTheDefaultIssuerReadsTheMountsKey(String issuerRef) {
		vault.role = new VaultSshRole("ca", true, false, true, Duration.ofSeconds(120), Duration.ZERO, Map.of(),
				Map.of(), issuerRef, "");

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
				Map.of(), null, "");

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
				Map.of("force-command", "/bin/true"), null, "");

		assertThat(refused("session").getMessage()).contains("default_critical_options");
	}

	@Test
	void aSessionRoleWhoseMaxTtlIsBelowTheInnerLegTtlIsRefused() {
		vault.role = new VaultSshRole("ca", true, false, true, Duration.ofSeconds(120), Duration.ofSeconds(120),
				Map.of(), Map.of(), null, "");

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
	 * The resolver derives the identity from the certificate's key id, so a
	 * user-facing role that lets the requester choose it lets any user claim any
	 * identity.
	 */
	@Test
	void aUserFacingRoleThatLetsTheRequesterChooseTheKeyIdIsRefused() {
		vault.role = new VaultSshRole("ca", true, false, true, Duration.ofSeconds(30), Duration.ZERO, Map.of(),
				Map.of(), null, "{{token_display_name}}");

		assertThat(refused("user", USERS).getMessage()).contains("allow_user_key_ids=true").contains("any identity");
	}

	@Test
	void aUserFacingRoleWithoutAKeyIdFormatIsRefused() {
		vault.role = new VaultSshRole("ca", true, false, false, Duration.ofSeconds(30), Duration.ZERO, Map.of(),
				Map.of(), null, "");

		assertThat(refused("user", USERS).getMessage()).contains("key_id_format");
	}

	/**
	 * Vault expands only {@code {{token_display_name}}}, {@code {{role_name}}} and
	 * {@code {{public_key_hash}}} in a key id. Only the first names the signer; the
	 * second is the same for everyone on the role and the third differs on every
	 * certificate.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"{{role_name}}", "{{public_key_hash}}", "machine-build01",
			"{{token_display_name}}-{{public_key_hash}}", "{{role_name}}-{{token_display_name}}",
			"{{identity.entity.name}}"})
	void aUserFacingRoleWhoseKeyIdDoesNotNameTheSignerIsRefused(String format) {
		vault.role = new VaultSshRole("ca", true, false, false, Duration.ofSeconds(30), Duration.ZERO, Map.of(),
				Map.of(), null, format);

		assertThat(refused("user", USERS).getMessage()).as(format).contains("key_id_format");
	}

	@ParameterizedTest
	@ValueSource(strings = {"{{token_display_name}}", "machine-build01-{{token_display_name}}"})
	void aUserFacingRoleWhoseKeyIdNamesTheSignerIsAdopted(String format) {
		vault.role = new VaultSshRole("ca", true, false, false, Duration.ofSeconds(30), Duration.ZERO, Map.of(),
				Map.of(), null, format);

		assertThat(provision("user", USERS, "ecdsa-p256").config().caKind()).isEqualTo("user");
	}

	@Test
	void aUserFacingCaNeedsTheKeyIdPatternConfigured() {
		keyIdPattern = null;
		vault.role = userRole(null);

		assertThat(refused("user", USERS).getMessage()).contains("sessionlayer.ca.vault.user-cert.key-id-pattern");
	}

	@Test
	void aUserFacingRoleOnAServerWithOneKeyPerMountIsAdopted() {
		vault.role = userRole(null);

		assertThat(provision("user", USERS, "ecdsa-p256").config().caKind()).isEqualTo("user");
		assertThat(vault.calls).contains("GET /v1/ssh-users/config/ca");
	}

	/**
	 * OpenBao reports {@code issuer_ref}. A user-facing role floating on the
	 * mount's default follows the default wherever it is moved - onto the session
	 * CA's issuer included, which nodes trust - and no per-signature check catches
	 * it, because users sign on it themselves.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"default", ""})
	void aUserFacingRoleFloatingOnTheDefaultIssuerIsRefused(String issuerRef) {
		vault.role = userRole(issuerRef);

		assertThat(refused("user", USERS).getMessage()).contains("floats on the mount's default issuer")
				.contains("issuer_ref");
		assertThat(vault.calls).doesNotContain("GET /v1/ssh-users/config/ca");
	}

	/** An issuer name can be moved onto another issuer; only the id cannot. */
	@Test
	void aUserFacingRolePinnedByIssuerNameIsRefused() {
		issuer("users", ISSUER_ID, (ECPublicKey) FakeVaultSshEngine.p256().getPublic());
		vault.role = userRole("users");

		assertThat(refused("user", USERS).getMessage()).contains("names its issuer by name").contains(ISSUER_ID);
	}

	@Test
	void aUserFacingRolePinnedByIssuerIdIsAdoptedWithThatIssuersKey() {
		ECPublicKey issuerKey = (ECPublicKey) FakeVaultSshEngine.p256().getPublic();
		issuer(ISSUER_ID, ISSUER_ID, issuerKey);
		vault.role = userRole(ISSUER_ID);

		assertThat(provision("user", USERS, "ecdsa-p256").material().publicKey()).isEqualTo(issuerKey.getEncoded());
	}

	/**
	 * Session and host roles may float: every certificate is checked against the
	 * pinned key.
	 */
	@Test
	void aSessionRoleMayNameItsIssuerByName() {
		issuer("session", ISSUER_ID, (ECPublicKey) FakeVaultSshEngine.p256().getPublic());
		vault.role = new VaultSshRole("ca", true, false, true, Duration.ofSeconds(120), Duration.ZERO, Map.of(),
				Map.of(), "session", "");

		assertThat(provision("session", REFERENCE, "ecdsa-p256").config().caKind()).isEqualTo("session");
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
