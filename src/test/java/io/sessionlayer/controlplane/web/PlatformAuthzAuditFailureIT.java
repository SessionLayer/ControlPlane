package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.audit.AuditEventStore;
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
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

/**
 * A platform-RBAC decision that cannot be audited is not acted on: the REST
 * call, and a metrics scrape, answers 5xx instead of the 200 or 403 the
 * decision would have produced, and a mutating call changes nothing.
 */
@AutoConfigureWebTestClient
// The mocked sink is only stubbed once the test starts, so keep the startup
// bootstrap runner (which audits) out of this context entirely.
@TestPropertySource(properties = "sessionlayer.bootstrap.enabled=false")
class PlatformAuthzAuditFailureIT extends AbstractAuthIT {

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

	@MockitoBean
	AuditEventStore audit;

	private final AtomicBoolean decisionAuditFails = new AtomicBoolean();

	@BeforeEach
	void onlyThePlatformDecisionAuditCanFail() {
		decisionAuditFails.set(false);
		when(audit.record(any(AuditEventStore.AuditRecord.class))).thenReturn(Mono.empty());
		when(audit.record(any(), any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
		when(audit.recordChange(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
		when(audit.record(any(), any(), eq("platform.authz"), any(), any(), any(), any()))
				.thenAnswer(invocation -> decisionAuditFails.get()
						? Mono.error(new IllegalStateException("audit sink unavailable"))
						: Mono.empty());
	}

	@Test
	void anAllowedCallWhoseDecisionCannotBeAuditedAnswers5xx() {
		String bearer = tokenWith("svc-pa-allow-" + UUID.randomUUID(), PlatformPermissions.RBAC_READ);
		get(bearer).expectStatus().isOk();

		decisionAuditFails.set(true);
		get(bearer).expectStatus().is5xxServerError();
	}

	@Test
	void aDeniedCallWhoseDecisionCannotBeAuditedAnswers5xx() {
		String bearer = tokenWith("svc-pa-deny-" + UUID.randomUUID());
		get(bearer).expectStatus().isForbidden();

		decisionAuditFails.set(true);
		get(bearer).expectStatus().is5xxServerError();
	}

	@Test
	void aMutationWhoseDecisionCannotBeAuditedChangesNothing() {
		String bearer = tokenWith("svc-pa-write-" + UUID.randomUUID(), PlatformPermissions.RBAC_WRITE);
		String name = "pa-unaudited-" + UUID.randomUUID();
		decisionAuditFails.set(true);

		client.post().uri("/v1/roles").header("Authorization", "Bearer " + bearer)
				.contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("name", name, "permissions", List.of(PlatformPermissions.RBAC_READ))).exchange()
				.expectStatus().is5xxServerError();

		assertThat(roles.findByName(name).block()).isNull();
	}

	// The scrape gate turns other authorization errors into a deny; an unaudited
	// decision is a server fault and must not read as a refusal.
	@Test
	void aScrapeWhoseDecisionCannotBeAuditedAnswers5xxWhileAnAuditedDenyStays403() {
		String scraper = tokenWith("svc-pa-scrape-" + UUID.randomUUID(), PlatformPermissions.METRICS_READ);
		String unbound = tokenWith("svc-pa-noscrape-" + UUID.randomUUID());
		scrape(scraper).expectStatus().isOk();
		scrape(unbound).expectStatus().isForbidden();

		decisionAuditFails.set(true);
		scrape(scraper).expectStatus().is5xxServerError();
		scrape(unbound).expectStatus().is5xxServerError();
	}

	private WebTestClient.ResponseSpec scrape(String bearer) {
		return client.get().uri("/actuator/prometheus").header("Authorization", "Bearer " + bearer).exchange();
	}

	private WebTestClient.ResponseSpec get(String bearer) {
		return client.get().uri("/v1/roles").header("Authorization", "Bearer " + bearer).exchange();
	}

	private String tokenWith(String saName, String... permissions) {
		ServiceAccount sa = serviceAccounts.save(ServiceAccount.create(saName, "test", "client_secret", null, "api"))
				.block();
		var issued = machineIdentity.issueCredential(sa.id(), "client_secret", null, null, false, "admin").block();
		if (permissions.length > 0) {
			PlatformRole role = roles
					.save(PlatformRole.create("pa-role-" + UUID.randomUUID(), List.of(permissions), "test", "default"))
					.block();
			bindings.save(RoleBinding.create(role.id(), "user", Identities.serviceAccount(saName), null, "default"))
					.block();
		}
		var token = machineIdentity.issueToken(new MachineIdentityService.TokenRequest("client_credentials", saName,
				null, null, issued.clientSecret(), null), "203.0.113.34").block();
		return token.accessToken();
	}
}
