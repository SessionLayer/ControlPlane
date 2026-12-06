package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.authz.Identities;
import io.sessionlayer.controlplane.data.config.PlatformRole;
import io.sessionlayer.controlplane.data.config.PlatformRoleRepository;
import io.sessionlayer.controlplane.data.config.RoleBinding;
import io.sessionlayer.controlplane.data.config.RoleBindingRepository;
import io.sessionlayer.controlplane.platform.PlatformAuthorizationService;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.platform.PlatformSubject;
import io.sessionlayer.controlplane.support.AbstractConfigApiIT;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.reactive.function.BodyInserters;

/**
 * Creating a service account needs only {@code user:manage}. Whatever it is
 * called, even a platform admin's email in any spelling, its principal is
 * {@code sa:<name>} and holds none of that person's role bindings.
 */
class ServiceAccountNamespaceIT extends AbstractConfigApiIT {

	@Autowired
	private PlatformRoleRepository roles;
	@Autowired
	private RoleBindingRepository bindings;
	@Autowired
	private PlatformAuthorizationService platformAuthorization;

	@Test
	void aServiceAccountNamedLikeAnAdminGetsNoneOfTheirBindings() {
		String admin = "admin-" + UUID.randomUUID() + "@corp.example";
		bindUser(admin, PlatformPermissions.RBAC_READ, PlatformPermissions.RBAC_WRITE);
		assertThat(platformAuthorization
				.authorize(new PlatformSubject(admin, List.of()), PlatformPermissions.RBAC_READ, null).block()
				.allowed()).isTrue();
		String userManager = tokenWith("svc-user-mgr-" + UUID.randomUUID(), PlatformPermissions.USER_MANAGE);

		for (String name : List.of(admin, admin.toUpperCase(Locale.ROOT),
				Character.toUpperCase(admin.charAt(0)) + admin.substring(1))) {
			String machineToken = accountToken(userManager, name);

			client.get().uri("/v1/role-bindings").header("Authorization", "Bearer " + machineToken).exchange()
					.expectStatus().isForbidden();
		}
	}

	@Test
	void aServiceAccountIsBoundByItsNamespacedPrincipal() {
		String name = "deploy-bot-" + UUID.randomUUID();
		String userManager = tokenWith("svc-user-mgr-" + UUID.randomUUID(), PlatformPermissions.USER_MANAGE);
		String machineToken = accountToken(userManager, name);
		client.get().uri("/v1/role-bindings").header("Authorization", "Bearer " + machineToken).exchange()
				.expectStatus().isForbidden();

		bindUser(Identities.serviceAccount(name), PlatformPermissions.RBAC_READ);

		client.get().uri("/v1/role-bindings").header("Authorization", "Bearer " + machineToken).exchange()
				.expectStatus().isOk();
	}

	private void bindUser(String subject, String... permissions) {
		PlatformRole role = roles
				.save(PlatformRole.create("role-" + UUID.randomUUID(), List.of(permissions), "test", "api")).block();
		bindings.save(RoleBinding.create(role.id(), "user", subject, null, "api")).block();
	}

	/**
	 * What a user:manage holder can do alone: create the account, a secret, a
	 * token.
	 */
	@SuppressWarnings("rawtypes")
	private String accountToken(String userManager, String name) {
		Map created = client.post().uri("/v1/service-accounts").header("Authorization", "Bearer " + userManager)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(Map.of("name", name, "authMethod", "client_secret"))
				.exchange().expectStatus().isCreated().returnResult(Map.class).getResponseBody().blockFirst();
		Map credential = client.post().uri("/v1/service-accounts/" + created.get("id") + "/credentials")
				.header("Authorization", "Bearer " + userManager).contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("credentialType", "client_secret")).exchange().expectStatus().isCreated()
				.returnResult(Map.class).getResponseBody().blockFirst();
		MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
		form.add("grant_type", "client_credentials");
		form.add("client_id", name);
		form.add("client_secret", (String) credential.get("clientSecret"));
		Map token = client.post().uri("/v1/oauth2/token").contentType(MediaType.APPLICATION_FORM_URLENCODED)
				.body(BodyInserters.fromFormData(form)).exchange().expectStatus().isOk().returnResult(Map.class)
				.getResponseBody().blockFirst();
		return (String) token.get("access_token");
	}
}
