package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.ca.wire.SshReader;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.support.RecordingVaultProxy;
import io.sessionlayer.controlplane.support.VaultDevServer;
import io.sessionlayer.controlplane.web.ApiProblemException;
import io.sessionlayer.controlplane.web.ApiProblemType;
import java.security.interfaces.ECPublicKey;
import org.junit.jupiter.api.Test;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.node.ObjectNode;

/**
 * The {@code vault} CA backend against OpenBao 2.7.3, plus what only OpenBao
 * has: several SSH issuers per mount, a movable default issuer, and movable
 * issuer names.
 */
class OpenBaoCaBackendIT extends AbstractVaultCaBackendIT {

	private static final VaultDevServer VAULT = VaultDevServer.openBao();
	private static final RecordingVaultProxy PROXY = new RecordingVaultProxy(VAULT.address(), tempDirectory());

	@DynamicPropertySource
	static void vault(DynamicPropertyRegistry registry) {
		vaultProperties(registry, VAULT, PROXY);
	}

	@Override
	protected VaultDevServer vault() {
		return VAULT;
	}

	@Override
	protected RecordingVaultProxy proxy() {
		return PROXY;
	}

	/**
	 * The drift: one mount holds the session CA's issuer and the users' issuer, and
	 * the users' role floats on the mount's default. The keys differ, so a key
	 * comparison passes - but moving the default issuer onto the session issuer
	 * makes the users' role sign with the key every node trusts, and the
	 * certificate a plain user gets logs in to nodes directly. Every shape of that
	 * configuration is refused, in both directions.
	 */
	@Test
	void aUserFacingCaThatCouldDriftOntoTheSessionKeyIsRefusedAtAdoptionAndRotation() {
		String shared = VAULT.mountSsh("ssh-shared");
		String sessionIssuer = VAULT.generateIssuer(shared, "session");
		String usersIssuer = VAULT.generateIssuer(shared, "users");
		ObjectNode sessionRole = VAULT.sessionRole();
		sessionRole.put("issuer_ref", sessionIssuer);
		VAULT.writeRole(shared, "session", sessionRole);
		adopt("session", shared + "/roles/session");
		VAULT.setDefaultIssuer(shared, usersIssuer);
		ObjectNode floating = VAULT.userRole(shared);
		floating.remove("issuer_ref");
		VAULT.writeRole(shared, "users", floating);

		// A floating user-facing role is refused.
		assertThat(adoptionRefused("user", shared + "/roles/users", "ecdsa-p256").getMessage())
				.contains("floats on the mount's default issuer");

		// What it would have allowed, reproduced on the server: move the default onto
		// the session issuer, and a plain user's certificate is signed by the session
		// key - the one key nodes trust.
		VAULT.setDefaultIssuer(shared, sessionIssuer);
		String user = "mallory" + unique();
		String userToken = VAULT.loginUser(user, shared, "users");
		VaultDevServer.Response issued = VAULT.signAs(userToken, shared, "users",
				SshEcdsaPublicKeys.toAuthorizedKey((ECPublicKey) MtlsTestSupport.generateEcKeyPair().getPublic(),
						CaKeyType.ECDSA_NISTP256, null),
				user, null);
		assertThat(issued.status()).isEqualTo(200);
		byte[] drifted = signatureKeyOf(blobOf(issued.body().path("data").path("signed_key").asString()));
		byte[] sessionKey = blobOf(VAULT.issuerPublicKeyLine(shared, sessionIssuer));
		assertThat(drifted).as("the user role now signs with the session key").isEqualTo(sessionKey);
		assertThat(caRotation().trustedCaKeys("session").block())
				.anySatisfy(line -> assertThat(blobOf(line)).isEqualTo(sessionKey));

		// Pinned by id but on the session CA's mount: still refused, the mount is
		// shared.
		ObjectNode pinnedOnShared = VAULT.userRole(shared);
		pinnedOnShared.put("issuer_ref", usersIssuer);
		VAULT.writeRole(shared, "users-pinned", pinnedOnShared);
		assertThat(adoptionRefused("user", shared + "/roles/users-pinned", "ecdsa-p256").getMessage())
				.contains("holds, or held, the 'session' CA's key");

		// On its own mount, pinned by name: refused - a name can be moved to another
		// issuer.
		String usersMount = VAULT.mountSsh("ssh-users");
		String ownIssuer = VAULT.generateIssuer(usersMount, "users");
		ObjectNode byName = VAULT.userRole(usersMount);
		byName.put("issuer_ref", "users");
		VAULT.writeRole(usersMount, "by-name", byName);
		assertThat(adoptionRefused("user", usersMount + "/roles/by-name", "ecdsa-p256").getMessage())
				.contains("names its issuer by name").contains(ownIssuer);

		// On its own mount, pinned by id: adopted, with that issuer's key.
		ObjectNode byId = VAULT.userRole(usersMount);
		byId.put("issuer_ref", ownIssuer);
		VAULT.writeRole(usersMount, "users", byId);
		CaConfig userCa = adopt("user", usersMount + "/roles/users");
		assertThat(caRotation().trustedCaKeys("user").block()).anySatisfy(
				line -> assertThat(blobOf(line)).isEqualTo(blobOf(VAULT.issuerPublicKeyLine(usersMount, ownIssuer))));

		// Rotation, both ways: the user CA onto the session CA's mount, and the
		// session CA onto the user CA's mount.
		assertThat(adoptionRefused("user", shared + "/roles/users-pinned", "ecdsa-p256").getMessage())
				.contains("holds, or held, the 'session' CA's key");
		ObjectNode sessionOnUsers = VAULT.sessionRole();
		sessionOnUsers.put("issuer_ref", VAULT.generateIssuer(usersMount, "session"));
		VAULT.writeRole(usersMount, "session", sessionOnUsers);
		ApiProblemException sessionRefused = adoptionRefused("session", usersMount + "/roles/session", "ecdsa-p256");
		assertThat(sessionRefused.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(sessionRefused.getMessage()).contains("holds, or held, the 'user' CA's key");
		assertThat(caConfigs().findByCaKindAndRotationState("user", "active").block().id()).isEqualTo(userCa.id());
	}

	private static byte[] signatureKeyOf(byte[] certificate) {
		SshReader reader = new SshReader(certificate);
		for (int i = 0; i < 4; i++) {
			reader.readString();
		}
		reader.readUint64();
		reader.readUint32();
		reader.readString();
		reader.readString();
		reader.readUint64();
		reader.readUint64();
		reader.readString();
		reader.readString();
		reader.readString();
		return reader.readString();
	}
}
