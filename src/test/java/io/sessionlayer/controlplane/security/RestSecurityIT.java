package io.sessionlayer.controlplane.security;

import io.sessionlayer.controlplane.authz.Identities;
import io.sessionlayer.controlplane.data.config.PlatformRole;
import io.sessionlayer.controlplane.data.config.PlatformRoleRepository;
import io.sessionlayer.controlplane.data.config.RoleBinding;
import io.sessionlayer.controlplane.data.config.RoleBindingRepository;
import io.sessionlayer.controlplane.data.config.ServiceAccount;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.machine.MachineIdentityService;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.AbstractAuthIT;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.http.MediaType;
import org.springframework.test.web.reactive.server.WebTestClient;

@AutoConfigureWebTestClient
class RestSecurityIT extends AbstractAuthIT {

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

	@Test
	void publicProbeIsOpenAndProtectedEndpointFailsClosed() {
		client.get().uri("/v1/healthz").exchange().expectStatus().isOk();
		client.post().uri("/v1/otp").contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("identity", "x", "allowedPrincipals", List.of("deploy"))).exchange().expectStatus()
				.isUnauthorized();
	}

	@Test
	void machineTokenBearerIsGatedByPlatformRbac() {
		String sa = "svc-rest-" + UUID.randomUUID();
		String token = machineTokenFor(sa);

		client.post().uri("/v1/otp").header("Authorization", "Bearer " + token).contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("identity", "alice", "allowedPrincipals", List.of("deploy"))).exchange()
				.expectStatus().isForbidden();

		PlatformRole role = roles.save(PlatformRole.create("rest-admin-" + UUID.randomUUID(),
				List.of(PlatformPermissions.USER_MANAGE), "test", "default")).block();
		bindings.save(RoleBinding.create(role.id(), "user", Identities.serviceAccount(sa), null, "default")).block();

		client.post().uri("/v1/otp").header("Authorization", "Bearer " + token).contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("identity", "alice", "allowedPrincipals", List.of("deploy"))).exchange()
				.expectStatus().isCreated().expectBody().jsonPath("$.otp").isNotEmpty();
	}

	/**
	 * The REST device flow needed a client certificate that never reaches the
	 * Control Plane (Q-5=a); the Gateway runs device flows over gRPC. Neither path
	 * exists, and the former public poll endpoint is no longer public.
	 */
	@Test
	void restDeviceFlowEndpointsAreGone() {
		for (String path : List.of("/v1/auth/device", "/v1/auth/device/poll")) {
			client.post().uri(path).contentType(MediaType.APPLICATION_JSON).bodyValue(Map.of("deviceCode", "x"))
					.exchange().expectStatus().isUnauthorized();
		}
		String token = machineTokenFor("svc-dev-" + UUID.randomUUID());
		for (String path : List.of("/v1/auth/device", "/v1/auth/device/poll")) {
			client.post().uri(path).header("Authorization", "Bearer " + token).contentType(MediaType.APPLICATION_JSON)
					.bodyValue(Map.of("deviceCode", "x")).exchange().expectStatus().isNotFound();
		}
	}

	private String machineTokenFor(String saName) {
		ServiceAccount sa = serviceAccounts.save(ServiceAccount.create(saName, "test", "client_secret", null, "api"))
				.block();
		var issued = machineIdentity.issueCredential(sa.id(), "client_secret", null, null, false, "admin").block();
		var token = machineIdentity.issueToken(new MachineIdentityService.TokenRequest("client_credentials", saName,
				null, null, issued.clientSecret(), null), "203.0.113.30").block();
		return token.accessToken();
	}
}
