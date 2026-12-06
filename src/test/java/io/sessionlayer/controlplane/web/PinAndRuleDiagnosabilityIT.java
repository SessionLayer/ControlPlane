package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.authz.Identities;
import io.sessionlayer.controlplane.data.config.PlatformRole;
import io.sessionlayer.controlplane.data.config.PlatformRoleRepository;
import io.sessionlayer.controlplane.data.config.RoleBinding;
import io.sessionlayer.controlplane.data.config.RoleBindingRepository;
import io.sessionlayer.controlplane.data.config.ServiceAccount;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.data.runtime.Pin;
import io.sessionlayer.controlplane.data.runtime.PinRepository;
import io.sessionlayer.controlplane.machine.MachineIdentityService;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.AbstractAuthIT;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.http.MediaType;
import org.springframework.test.web.reactive.server.WebTestClient;

@AutoConfigureWebTestClient
class PinAndRuleDiagnosabilityIT extends AbstractAuthIT {

	@Autowired
	WebTestClient client;
	@Autowired
	MachineIdentityService machineIdentity;
	@Autowired
	PinRepository pinRepository;
	@Autowired
	ServiceAccountRepository serviceAccounts;
	@Autowired
	PlatformRoleRepository roles;
	@Autowired
	RoleBindingRepository bindings;

	@Test
	void pinsListEveryIdentityWhenNoneIsNamedAndFilterWhenOneIs() {
		String token = tokenWith("svc-pins-" + unique(), PlatformPermissions.USER_MANAGE);
		String alice = "alice-" + unique();
		String bob = "bob-" + unique();
		createPin(token, alice);
		createPin(token, bob);

		// The unfiltered form is what offboarding and incident review need: a pin
		// authenticates on its own and outlives its session, so one nobody has
		// accounted for is standing access. Asserting it spans MORE THAN ONE identity
		// is the assertion - a single-identity result would also pass a weaker check.
		List<String> everyone = pinIdentities(token, "/v1/pins");
		assertThat(everyone).contains(alice, bob);

		assertThat(pinIdentities(token, "/v1/pins?identity=" + alice)).containsExactly(alice);
	}

	// Every pin read says where the pin came from, so an operator can tell the pins
	// a login created from the ones an admin did.
	@Test
	void everyPinReadCarriesItsOrigin() {
		String token = tokenWith("svc-pin-origin-" + unique(), PlatformPermissions.USER_MANAGE);
		String identity = "origin-" + unique();
		createPin(token, identity);
		pinRepository.save(Pin.create("SHA256:" + UUID.randomUUID(), identity, "10.0.0.1/32", List.of("deploy"),
				Instant.now().plusSeconds(600), Pin.KIND_AUTO)).block();

		assertThat(pinField(token, "/v1/pins?identity=" + identity, "origin")).containsExactlyInAnyOrder("admin",
				"auto");
	}

	// A revoke is final: re-pinning the key is a new pin, and the revoked one stays
	// revoked. The pin list and revoke-by-id see one live row beside the history.
	@Test
	void anAdminRePinAfterARevokeIsANewPinAndTheRevokedOneStays() {
		String token = tokenWith("svc-repin-" + unique(), PlatformPermissions.USER_MANAGE);
		String identity = "repin-" + unique();
		String fingerprint = "SHA256:" + UUID.randomUUID();
		String first = createPin(token, identity, fingerprint);
		client.delete().uri("/v1/pins/" + first).header("Authorization", "Bearer " + token).exchange().expectStatus()
				.isNoContent();
		Instant revokedAt = pinRepository.findById(UUID.fromString(first)).block().revokedAt();

		String second = createPin(token, identity, fingerprint);

		assertThat(second).isNotEqualTo(first);
		assertThat(pinRepository.findById(UUID.fromString(first)).block().revokedAt()).isEqualTo(revokedAt);
		assertThat(pinField(token, "/v1/pins?identity=" + identity, "id")).containsExactly(second);
		client.delete().uri("/v1/pins/" + second).header("Authorization", "Bearer " + token).exchange().expectStatus()
				.isNoContent();
		assertThat(pinField(token, "/v1/pins?identity=" + identity, "id")).isEmpty();
		assertThat(pinRepository.findById(UUID.fromString(first)).block().revokedAt()).isEqualTo(revokedAt);
	}

	@Test
	void aDenyRuleNeedsNoTtlAndAnAllowWithoutOneIsRefusedByName() {
		String token = tokenWith("svc-rules-" + unique(), PlatformPermissions.RBAC_WRITE,
				PlatformPermissions.RBAC_READ);

		client.post().uri("/v1/rules").header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(rule("deny-" + unique(), "deny", null)).exchange()
				.expectStatus().isCreated().expectBody().jsonPath("$.ttlSeconds").doesNotExist().jsonPath("$.id")
				.isNotEmpty();

		// A value sent on a deny is stored and echoed back unchanged: "ignored" is what
		// the evaluator does with it, not a licence to rewrite a caller's field - and
		// nulling it would silently drop the value on the next update of every deny
		// rule that carries one today, because the column used to demand one.
		client.post().uri("/v1/rules").header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(rule("deny2-" + unique(), "deny", 3600)).exchange()
				.expectStatus().isCreated().expectBody().jsonPath("$.ttlSeconds").isEqualTo(3600);

		client.post().uri("/v1/rules").header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(rule("deny3-" + unique(), "deny", 0)).exchange()
				.expectStatus().isEqualTo(422).expectBody().jsonPath("$.detail")
				.value(detail -> assertThat((String) detail).contains("ttlSeconds"));

		client.post().uri("/v1/rules").header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(rule("allow-" + unique(), "allow", null)).exchange()
				.expectStatus().isEqualTo(422).expectHeader()
				.contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON).expectBody().jsonPath("$.detail")
				.value(detail -> assertThat((String) detail).contains("ttlSeconds"));

		client.post().uri("/v1/rules").header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(rule("allow2-" + unique(), "allow", 3600)).exchange()
				.expectStatus().isCreated().expectBody().jsonPath("$.ttlSeconds").isEqualTo(3600);
	}

	@Test
	void aFrameworkBindingFailureIsAProblemDocumentThatNamesTheField() {
		String token = tokenWith("svc-bind-" + unique(), PlatformPermissions.RBAC_WRITE);

		// principals is required by the schema, so this fails inside Spring's binding
		// before any handler runs.
		client.post().uri("/v1/rules").header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("name", "bind-" + unique(), "identitySelector", Map.of("identities", List.of("x")),
						"nodeLabelSelector", Map.of(), "effect", "deny"))
				.exchange().expectStatus().isBadRequest().expectHeader()
				.contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON).expectBody().jsonPath("$.type")
				.isEqualTo("about:blank").jsonPath("$.detail")
				.value(detail -> assertThat((String) detail).contains("principals"));
	}

	private Map<String, Object> rule(String name, String effect, Integer ttlSeconds) {
		Map<String, Object> body = new java.util.LinkedHashMap<>();
		body.put("name", name);
		body.put("identitySelector", Map.of("identities", List.of("someone")));
		body.put("nodeLabelSelector", Map.of());
		body.put("principals", List.of("deploy"));
		body.put("effect", effect);
		if (ttlSeconds != null) {
			body.put("ttlSeconds", ttlSeconds);
		}
		return body;
	}

	private void createPin(String token, String identity) {
		createPin(token, identity, "SHA256:" + UUID.randomUUID());
	}

	@SuppressWarnings("unchecked")
	private String createPin(String token, String identity, String fingerprint) {
		Map<String, Object> created = client.post().uri("/v1/pins").header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("fingerprint", fingerprint, "identity", identity, "principals", List.of("deploy"),
						"ttlSeconds", 3600))
				.exchange().expectStatus().isCreated().expectBody(Map.class).returnResult().getResponseBody();
		return (String) created.get("id");
	}

	private List<String> pinIdentities(String token, String uri) {
		return pinField(token, uri, "identity");
	}

	@SuppressWarnings("unchecked")
	private List<String> pinField(String token, String uri, String field) {
		Map<?, ?> body = client.get().uri(uri).header("Authorization", "Bearer " + token).exchange().expectStatus()
				.isOk().expectBody(Map.class).returnResult().getResponseBody();
		List<Map<String, Object>> pins = (List<Map<String, Object>>) body.get("pins");
		return pins.stream().map(pin -> (String) pin.get(field)).toList();
	}

	private String tokenWith(String saName, String... permissions) {
		ServiceAccount sa = serviceAccounts.save(ServiceAccount.create(saName, "test", "client_secret", "api")).block();
		var issued = machineIdentity.issueCredential(sa.id(), "client_secret", null, null, false, "admin").block();
		if (permissions.length > 0) {
			PlatformRole role = roles.save(
					PlatformRole.create("diag-role-" + UUID.randomUUID(), List.of(permissions), "test", "default"))
					.block();
			bindings.save(RoleBinding.create(role.id(), "user", Identities.serviceAccount(saName), null, "default"))
					.block();
		}
		var token = machineIdentity.issueToken(new MachineIdentityService.TokenRequest("client_credentials", saName,
				null, null, issued.clientSecret(), null), "203.0.113.30").block();
		return token.accessToken();
	}

	private static String unique() {
		return UUID.randomUUID().toString().substring(0, 8);
	}
}
