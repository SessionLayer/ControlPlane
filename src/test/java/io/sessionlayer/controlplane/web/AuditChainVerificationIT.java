package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.audit.AuditChainTestSupport;
import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.authz.Identities;
import io.sessionlayer.controlplane.data.config.PlatformRole;
import io.sessionlayer.controlplane.data.config.PlatformRoleRepository;
import io.sessionlayer.controlplane.data.config.RoleBinding;
import io.sessionlayer.controlplane.data.config.RoleBindingRepository;
import io.sessionlayer.controlplane.data.config.ServiceAccount;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.machine.MachineIdentityService;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.AbstractConfigApiIT;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * W-85: GET /v1/audit-chain/verification walks the chain on the Control Plane's
 * own encoding, for an unscoped audit reader only, and audits itself.
 *
 * <p>
 * The shared test database holds deliberately backdated rows from search tests,
 * so the walks here start from a checkpoint taken by each test; the walk from
 * the oldest row is covered on a database of its own by AuditRetentionChainIT.
 */
class AuditChainVerificationIT extends AbstractConfigApiIT {

	private static final JsonMapper JSON = JsonMapper.builder().build();

	@Autowired
	private AuditEventStore store;
	@Autowired
	private ServiceAccountRepository serviceAccounts;
	@Autowired
	private MachineIdentityService machineIdentity;
	@Autowired
	private PlatformRoleRepository roles;
	@Autowired
	private RoleBindingRepository bindings;

	@Test
	void anUnscopedReaderVerifiesFromACheckpointInPagesAndTheWalkIsAudited() {
		String reader = "svc-chain-verify-" + UUID.randomUUID();
		String token = tokenWith(reader, PlatformPermissions.AUDIT_READ);
		AuditChainTestSupport.Checkpoint start = AuditChainTestSupport.checkpoint(auditEvents);
		for (int i = 0; i < 3; i++) {
			store.record("chain-verify", null, "verify.probe", "success", UUID.randomUUID(), null,
					Map.of("i", Integer.toString(i))).block();
		}

		JsonNode firstPage = verify(token,
				"fromSeq=" + start.seq() + "&recordHash=" + start.recordHash() + "&maxRows=2");
		assertThat(firstPage.get("valid").asBoolean()).isTrue();
		assertThat(firstPage.get("complete").asBoolean()).isFalse();
		assertThat(firstPage.get("anchor").asString()).isEqualTo("checkpoint");
		assertThat(firstPage.get("rowsVerified").asLong()).isEqualTo(2);
		assertThat(firstPage.get("first").get("seq").asLong()).isEqualTo(start.seq());
		assertThat(firstPage.has("failure")).isFalse();

		JsonNode head = firstPage.get("head");
		JsonNode rest = verify(token,
				"fromSeq=" + head.get("seq").asLong() + "&recordHash=" + head.get("recordHash").asString());
		assertThat(rest.get("valid").asBoolean()).as(rest.toString()).isTrue();
		assertThat(rest.get("complete").asBoolean()).isTrue();
		assertThat(rest.get("head").get("occurredAt").asString()).isNotEmpty();

		List<AuditEvent> audited = auditEvents.findByActor(Identities.serviceAccount(reader)).collectList().block();
		assertThat(audited).filteredOn(e -> "audit.verify".equals(e.action())).hasSize(2)
				.allSatisfy(e -> assertThat(e.outcome()).isEqualTo("success"));
	}

	@Test
	void aWrongCheckpointIsAFailedWalkNotAnError() {
		String token = tokenWith("svc-chain-wrong-" + UUID.randomUUID(), PlatformPermissions.AUDIT_READ);
		AuditChainTestSupport.Checkpoint start = AuditChainTestSupport.checkpoint(auditEvents);

		JsonNode result = verify(token, "fromSeq=" + start.seq() + "&recordHash=" + "0".repeat(64));

		assertThat(result.get("valid").asBoolean()).isFalse();
		assertThat(result.get("failure").get("reason").asString()).isEqualTo("checkpoint_mismatch");
		assertThat(result.get("failure").get("seq").asLong()).isEqualTo(start.seq());
	}

	@Test
	void theWalkFromTheOldestRowAnswersWithItsAnchor() {
		String token = tokenWith("svc-chain-oldest-" + UUID.randomUUID(), PlatformPermissions.AUDIT_READ);

		JsonNode result = verify(token, "maxRows=1");

		assertThat(result.get("anchor").asString()).isIn("genesis", "prune_boundary");
		assertThat(result.get("first").get("seq").asLong()).isPositive();
	}

	@Test
	void aScopedReaderOrNoReaderIsForbidden() {
		ObjectNode scope = JSON.createObjectNode();
		scope.set("node_labels", JSON.createObjectNode().put("env", "prod"));
		String scoped = scopedToken("svc-chain-scoped-" + UUID.randomUUID(), scope, PlatformPermissions.AUDIT_READ);
		String none = tokenWith("svc-chain-none-" + UUID.randomUUID());

		client.get().uri("/v1/audit-chain/verification").header("Authorization", "Bearer " + scoped).exchange()
				.expectStatus().isForbidden();
		client.get().uri("/v1/audit-chain/verification").header("Authorization", "Bearer " + none).exchange()
				.expectStatus().isForbidden();
	}

	@Test
	void malformedParametersAreBadRequests() {
		String token = tokenWith("svc-chain-bad-" + UUID.randomUUID(), PlatformPermissions.AUDIT_READ);

		for (String query : List.of("recordHash=" + "a".repeat(64), "fromSeq=1&recordHash=XYZ", "maxRows=0",
				"maxRows=50001", "fromSeq=0")) {
			client.get().uri("/v1/audit-chain/verification?" + query).header("Authorization", "Bearer " + token)
					.exchange().expectStatus().isBadRequest().expectHeader()
					.contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON);
		}
	}

	private JsonNode verify(String token, String query) {
		byte[] body = client.get().uri("/v1/audit-chain/verification?" + query)
				.header("Authorization", "Bearer " + token).exchange().expectStatus().isOk().expectBody().returnResult()
				.getResponseBody();
		return JSON.readTree(body);
	}

	private String scopedToken(String saName, JsonNode scope, String... permissions) {
		ServiceAccount sa = serviceAccounts.save(ServiceAccount.create(saName, "test", "client_secret", "api")).block();
		var issued = machineIdentity.issueCredential(sa.id(), "client_secret", null, null, false, "admin").block();
		PlatformRole role = roles
				.save(PlatformRole.create("role-" + UUID.randomUUID(), List.of(permissions), "test", "default"))
				.block();
		bindings.save(RoleBinding.create(role.id(), "user", Identities.serviceAccount(saName), scope, "default"))
				.block();
		return machineIdentity.issueToken(new MachineIdentityService.TokenRequest("client_credentials", saName, null,
				null, issued.clientSecret(), null), "203.0.113.30").block().accessToken();
	}
}
