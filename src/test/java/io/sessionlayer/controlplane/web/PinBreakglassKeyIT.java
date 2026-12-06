package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sessionlayer.controlplane.authz.Identities;
import io.sessionlayer.controlplane.breakglass.BreakglassCredentialService;
import io.sessionlayer.controlplane.ca.wire.SshWriter;
import io.sessionlayer.controlplane.data.config.PlatformRole;
import io.sessionlayer.controlplane.data.config.PlatformRoleRepository;
import io.sessionlayer.controlplane.data.config.RoleBinding;
import io.sessionlayer.controlplane.data.config.RoleBindingRepository;
import io.sessionlayer.controlplane.data.config.ServiceAccount;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.data.runtime.BreakglassCredentialRepository;
import io.sessionlayer.controlplane.data.runtime.PinRepository;
import io.sessionlayer.controlplane.machine.MachineIdentityService;
import io.sessionlayer.controlplane.pin.PinService;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.AbstractAuthIT;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.http.MediaType;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.web.reactive.server.WebTestClient;

/**
 * A key is a pin or a break-glass credential, never both. Break-glass requires
 * the security key's user verification; a pin of the same key would
 * authenticate it with none.
 */
@AutoConfigureWebTestClient
class PinBreakglassKeyIT extends AbstractAuthIT {

	private static final SecureRandom RANDOM = new SecureRandom();

	@Autowired
	WebTestClient client;
	@Autowired
	MachineIdentityService machineIdentity;
	@Autowired
	ServiceAccountRepository serviceAccounts;
	@Autowired
	PlatformRoleRepository roles;
	@Autowired
	RoleBindingRepository bindings;
	@Autowired
	BreakglassCredentialService breakglass;
	@Autowired
	BreakglassCredentialRepository breakglassCredentials;
	@Autowired
	PinService pinService;
	@Autowired
	PinRepository pins;
	@Autowired
	DatabaseClient db;

	@Test
	void anAdminPinOfABreakglassKeyIsRefusedAndAudited() {
		String token = tokenWith("svc-pin-bg-" + unique(), PlatformPermissions.USER_MANAGE);
		byte[] key = skBlob();
		String fingerprint = openSshFingerprint(key);
		String identity = "bg-owner-" + unique();
		breakglass.register(key, identity, List.of("root"), null, null, "admin").block();

		client.post().uri("/v1/pins").header("Authorization", "Bearer " + token).contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("fingerprint", fingerprint, "identity", identity, "principals", List.of("deploy"),
						"ttlSeconds", 600))
				.exchange().expectStatus().isBadRequest().expectHeader()
				.contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON);

		assertThat(pins.findByFingerprint(fingerprint).collectList().block()).isEmpty();
		assertThat(latest("pin.create", identity)).isEqualTo("denied|fingerprint_is_breakglass_credential|admin");
	}

	@Test
	void aRevokedBreakglassCredentialStillCannotBePinned() {
		byte[] key = skBlob();
		String identity = "bg-revoked-" + unique();
		UUID credential = breakglass.register(key, identity, List.of("root"), null, null, "admin").block().id();
		breakglass.revoke(credential, "admin").block();

		String fingerprint = openSshFingerprint(key);
		assertThatThrownBy(() -> pinService.create(fingerprint, identity, null, List.of("deploy"), 600, "admin").block())
				.isInstanceOf(IllegalArgumentException.class).hasMessage(PinService.BREAKGLASS_KEY_REFUSED);
		assertThat(pins.findByFingerprint(fingerprint).collectList().block()).isEmpty();
	}

	// The other direction: a key with a live pin is refused as a break-glass
	// credential (refusing is one invariant; revoking the pin instead would let a
	// break-glass registration silently cut a user's access).
	@Test
	void registeringAPinnedKeyForBreakglassIsRefusedAndAudited() {
		String token = tokenWith("svc-bg-pinned-" + unique(), PlatformPermissions.BREAKGLASS_MANAGE);
		byte[] key = skBlob();
		String fingerprint = openSshFingerprint(key);
		String identity = "pinned-" + unique();
		pinService.create(fingerprint, identity, null, List.of("deploy"), 600, "admin").block();

		client.post().uri("/v1/breakglass/credentials").header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("publicKey", Base64.getEncoder().encodeToString(key), "identity", identity,
						"allowedPrincipals", List.of("root")))
				.exchange().expectStatus().isBadRequest().expectHeader()
				.contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON).expectBody()
				.jsonPath("$.detail").isEqualTo(BreakglassCredentialService.KEY_PINNED);

		assertThat(breakglassCredentials.existsByKeyFingerprint(fingerprint).block()).isFalse();
		assertThat(latest("breakglass.credential.register", identity)).isEqualTo("denied|fingerprint_pinned|null");
	}

	@Test
	void onceItsPinIsRevokedTheKeyMayBecomeABreakglassCredential() {
		byte[] key = skBlob();
		String fingerprint = openSshFingerprint(key);
		String identity = "was-pinned-" + unique();
		UUID pin = pinService.create(fingerprint, identity, null, List.of("deploy"), 600, "admin").block().id();
		pinService.revoke(pin, "admin", "rotating to break-glass").block();

		breakglass.register(key, identity, List.of("root"), null, null, "admin").block();

		assertThat(breakglassCredentials.existsByKeyFingerprint(fingerprint).block()).isTrue();
	}

	private String latest(String action, String identity) {
		return db
				.sql("SELECT outcome || '|' || coalesce(detail->>'reason', 'null') || '|' "
						+ "|| coalesce(detail->>'origin', 'null') FROM runtime.audit_event "
						+ "WHERE action = :action AND subject = :identity ORDER BY seq DESC LIMIT 1")
				.bind("action", action).bind("identity", identity).map(row -> row.get(0, String.class)).one()
				.block();
	}

	// A distinct key per test: break-glass fingerprints are unique.
	private static byte[] skBlob() {
		byte[] q = new byte[65];
		RANDOM.nextBytes(q);
		q[0] = 0x04;
		return new SshWriter().writeString("sk-ecdsa-sha2-nistp256@openssh.com").writeString("nistp256").writeString(q)
				.writeString("ssh:").toByteArray();
	}

	private String tokenWith(String saName, String... permissions) {
		ServiceAccount sa = serviceAccounts.save(ServiceAccount.create(saName, "test", "client_secret", "api")).block();
		var issued = machineIdentity.issueCredential(sa.id(), "client_secret", null, null, false, "admin").block();
		PlatformRole role = roles
				.save(PlatformRole.create("pin-bg-role-" + UUID.randomUUID(), List.of(permissions), "test", "default"))
				.block();
		bindings.save(RoleBinding.create(role.id(), "user", Identities.serviceAccount(saName), null, "default"))
				.block();
		var token = machineIdentity.issueToken(new MachineIdentityService.TokenRequest("client_credentials", saName,
				null, null, issued.clientSecret(), null), "203.0.113.31").block();
		return token.accessToken();
	}

	// OpenSSH's SHA256 fingerprint of a public key blob: the form the break-glass
	// store keys on and a pin request carries.
	private static String openSshFingerprint(byte[] blob) {
		try {
			return "SHA256:" + Base64.getEncoder().withoutPadding()
					.encodeToString(MessageDigest.getInstance("SHA-256").digest(blob));
		} catch (NoSuchAlgorithmException impossible) {
			throw new IllegalStateException(impossible);
		}
	}

	private static String unique() {
		return UUID.randomUUID().toString().substring(0, 8);
	}
}
