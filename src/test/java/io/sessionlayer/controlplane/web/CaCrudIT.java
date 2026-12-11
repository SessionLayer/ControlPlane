package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.sessionlayer.controlplane.authz.Identities;
import io.sessionlayer.controlplane.ca.CaRotationService;
import io.sessionlayer.controlplane.configapi.CaConfigService;
import io.sessionlayer.controlplane.configapi.CaRotationStepService;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.AbstractConfigApiIT;
import io.sessionlayer.controlplane.support.CaConfigCleanup;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;

class CaCrudIT extends AbstractConfigApiIT {

	private static final String RACE_ACTOR = "svc-ca-race";

	@Autowired
	private CaConfigRepository caConfigs;
	@Autowired
	private CaConfigService caConfigService;
	@Autowired
	private CaRotationStepService rotationSteps;
	@Autowired
	private CaRotationService rotationService;
	@Autowired
	private DatabaseClient db;

	// Azure enabled (this class only, additively over AbstractAuthIT's own
	// @DynamicPropertySource) so the write-path keyReference checks below exercise
	// the real KeyVaultKeyReference.parse gate in CaConfigService.validate rather
	// than the "not configured" branch. No network call happens at bean
	// construction (AzureKeyVaultSignerFactory resolves the credential chain
	// lazily), so this is safe without real Azure credentials.
	@DynamicPropertySource
	static void azureProperties(DynamicPropertyRegistry registry) {
		registry.add("sessionlayer.ca.azure.enabled", () -> "true");
		registry.add("sessionlayer.ca.azure.vault-uri", () -> "https://sl.vault.azure.net");
	}

	// deleteAll is safe here only because the AbstractAuthIT context disables
	// cold-start + the mTLS server (so nothing else provisions a ca_config row) and
	// Failsafe runs ITs serially; the data-layer suites use a separate container.
	@AfterEach
	void resetCas() {
		CaConfigCleanup.deleteAll(db);
	}

	private Map<String, Object> caBody(String name, String kind, String backend, String keyReference,
			String algorithm) {
		Map<String, Object> body = new HashMap<>();
		body.put("name", name);
		body.put("caKind", kind);
		body.put("backend", backend);
		body.put("keyReference", keyReference);
		body.put("algorithm", algorithm);
		return body;
	}

	@Test
	void createValidatesPersistsAndAudits() {
		String admin = "svc-ca-admin-" + UUID.randomUUID();
		String token = tokenWith(admin, PlatformPermissions.CA_MANAGE);
		String name = "ca-" + UUID.randomUUID();

		client.post().uri("/v1/cas").header("Authorization", "Bearer " + token).contentType(MediaType.APPLICATION_JSON)
				.bodyValue(caBody(name, "user", "local", "local:handle-" + UUID.randomUUID(), "ecdsa-p256")).exchange()
				.expectStatus().isCreated().expectBody().jsonPath("$.id").isNotEmpty().jsonPath("$.name")
				.isEqualTo(name).jsonPath("$.caKind").isEqualTo("user").jsonPath("$.backend").isEqualTo("local")
				.jsonPath("$.algorithm").isEqualTo("ecdsa-p256").jsonPath("$.origin").isEqualTo("api")
				.jsonPath("$.rotationState").isEqualTo("active").jsonPath("$.version").isEqualTo(0);

		client.get().uri("/v1/cas").header("Authorization", "Bearer " + token).exchange().expectStatus().isOk()
				.expectBody().jsonPath("$.items").isArray();
		List<AuditEvent> audit = auditEvents.findByActor(Identities.serviceAccount(admin)).collectList().block();
		assertThat(audit).anySatisfy(e -> assertThat(e.action()).isEqualTo("ca.create"));
	}

	@Test
	void privateKeyMaterialRejectedPreCommit() {
		String token = tokenWith("svc-ca-priv-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE);

		client.post().uri("/v1/cas").header("Authorization", "Bearer " + token).contentType(MediaType.APPLICATION_JSON)
				.bodyValue(caBody("ca-" + UUID.randomUUID(), "user", "local",
						"-----BEGIN PRIVATE KEY-----\nMIIB...\n-----END PRIVATE KEY-----", "ecdsa-p256"))
				.exchange().expectStatus().isEqualTo(422).expectHeader()
				.contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON).expectBody().jsonPath("$.title")
				.isEqualTo("Invalid configuration").jsonPath("$.type")
				.isEqualTo("https://sessionlayer.github.io/problems/validation-error");
	}

	@Test
	void azureKeyvaultWithP384RejectedPreCommit() {
		String token = tokenWith("svc-ca-d6-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE);

		// The Azure Key Vault signer signs with P-256 only -> 422. azure_keyvault
		// itself is a real, signer-backed backend now, so this must fail on the
		// algorithm, not on "no signer in this build" (that would mean the backend
		// capability flip regressed).
		client.post().uri("/v1/cas").header("Authorization", "Bearer " + token).contentType(MediaType.APPLICATION_JSON)
				.bodyValue(caBody("ca-" + UUID.randomUUID(), "user", "azure_keyvault", "azurekv://vault/key",
						"ecdsa-p384"))
				.exchange().expectStatus().isEqualTo(422).expectBody().jsonPath("$.title")
				.isEqualTo("Invalid configuration").jsonPath("$.detail").value(detail -> assertThat((String) detail)
						.contains("ecdsa-p384").doesNotContain("no signer in this build"));
	}

	@Test
	void manageGatesWritesAndReadsRotateNeedsCaRotate() {
		String noneToken = tokenWith("svc-ca-none-" + UUID.randomUUID());
		client.post().uri("/v1/cas").header("Authorization", "Bearer " + noneToken)
				.contentType(MediaType.APPLICATION_JSON)
				.bodyValue(caBody("ca-" + UUID.randomUUID(), "user", "local", "local:x", "ecdsa-p256")).exchange()
				.expectStatus().isForbidden();
		client.get().uri("/v1/cas").header("Authorization", "Bearer " + noneToken).exchange().expectStatus()
				.isForbidden();

		String rotateOnly = tokenWith("svc-ca-rot-" + UUID.randomUUID(), PlatformPermissions.CA_ROTATE);
		client.post().uri("/v1/cas").header("Authorization", "Bearer " + rotateOnly)
				.contentType(MediaType.APPLICATION_JSON)
				.bodyValue(caBody("ca-" + UUID.randomUUID(), "user", "local", "local:x", "ecdsa-p256")).exchange()
				.expectStatus().isForbidden();
		client.get().uri("/v1/cas").header("Authorization", "Bearer " + rotateOnly).exchange().expectStatus()
				.isForbidden();

		String manage = tokenWith("svc-ca-mng-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE);
		client.get().uri("/v1/cas").header("Authorization", "Bearer " + manage).exchange().expectStatus().isOk();
		client.post().uri("/v1/cas/" + UUID.randomUUID() + "/rotate").header("Authorization", "Bearer " + manage)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(Map.of()).exchange().expectStatus().isForbidden();
	}

	@Test
	void getUpdateRoundTripWithOptimisticConcurrency() {
		String token = tokenWith("svc-ca-rt-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE);
		String name = "ca-" + UUID.randomUUID();
		String id = create(token, caBody(name, "session", "local", "local:seed", "ecdsa-p256"));

		client.get().uri("/v1/cas/" + id).header("Authorization", "Bearer " + token).exchange().expectStatus().isOk()
				.expectBody().jsonPath("$.backend").isEqualTo("local").jsonPath("$.algorithm").isEqualTo("ecdsa-p256");

		client.put().uri("/v1/cas/" + id).header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("backend", "local", "keyReference", "local:rotated", "algorithm", "ecdsa-p384",
						"version", 0))
				.exchange().expectStatus().isEqualTo(409).expectBody().jsonPath("$.detail")
				.value(detail -> assertThat((String) detail).contains("/v1/cas/{caId}/rotate"));

		client.get().uri("/v1/cas/" + id).header("Authorization", "Bearer " + token).exchange().expectStatus().isOk()
				.expectBody().jsonPath("$.backend").isEqualTo("local").jsonPath("$.keyReference")
				.isEqualTo("local:seed").jsonPath("$.algorithm").isEqualTo("ecdsa-p256").jsonPath("$.version")
				.isEqualTo(0);

		// An expired row (seeded directly; the API only ever mints active CAs) is out
		// of trust, so it keeps the coverage the guard above necessarily removes
		// from the trusted states: PUT still round-trips backend/keyReference/algorithm
		// with optimistic concurrency intact.
		CaConfig expired = caConfigs.save(CaConfig.create("ca-expired-" + UUID.randomUUID(), "session", "local",
				"local:expired-seed", "ecdsa-p256", "expired", "default")).block();

		client.put().uri("/v1/cas/" + expired.id()).header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("backend", "local", "keyReference", "local:expired-rotated", "algorithm",
						"ecdsa-p384", "version", 0))
				.exchange().expectStatus().isOk().expectBody().jsonPath("$.backend").isEqualTo("local")
				.jsonPath("$.algorithm").isEqualTo("ecdsa-p384").jsonPath("$.keyReference")
				.isEqualTo("local:expired-rotated").jsonPath("$.rotationState").isEqualTo("expired")
				.jsonPath("$.origin").isEqualTo("api").jsonPath("$.version").isEqualTo(1);

		client.put().uri("/v1/cas/" + expired.id()).header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON)
				.bodyValue(
						Map.of("backend", "local", "keyReference", "local:z", "algorithm", "ecdsa-p256", "version", 0))
				.exchange().expectStatus().isEqualTo(409);
	}

	/**
	 * A CA leaves the trusted set only through a rotation step: an incoming CA is
	 * abandoned with ca:rotate, an outgoing one only drains, and the key fields of
	 * any trusted CA cannot be edited.
	 */
	@Test
	void deleteAndUpdateFollowTheRotationState() {
		String both = tokenWith("svc-ca-both-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE,
				PlatformPermissions.CA_ROTATE);
		String manageOnly = tokenWith("svc-ca-mng4-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE);
		String rotateOnly = tokenWith("svc-ca-rot4-" + UUID.randomUUID(), PlatformPermissions.CA_ROTATE);
		String original = create(both,
				caBody("ca-" + UUID.randomUUID(), "session", "local", "local:seed", "ecdsa-p256"));
		String incoming = (String) rotate(both, original).get("id");

		// Abandoning a rotation is a rotation step: ca:manage alone is not enough.
		deleteCa(manageOnly, incoming).expectStatus().isForbidden();
		putKey(both, incoming, 0).expectStatus().isEqualTo(409).expectBody().jsonPath("$.detail")
				.value(detail -> assertThat((String) detail).contains("incoming").contains("rotate"));

		step(both, incoming, "promote", null).expectStatus().isOk();
		putKey(both, original, 1).expectStatus().isEqualTo(409);
		deleteCa(both, original).expectStatus().isEqualTo(409).expectBody().jsonPath("$.detail").value(
				detail -> assertThat((String) detail).contains("/v1/cas/" + original + "/drain").contains("force"));
		client.get().uri("/v1/cas/" + original).header("Authorization", "Bearer " + both).exchange().expectStatus()
				.isOk().expectBody().jsonPath("$.rotationState").isEqualTo("outgoing");
		step(both, original, "drain", Map.of()).expectStatus().isEqualTo(409).expectBody().jsonPath("$.drainableAt")
				.value(at -> assertThat(Instant.parse((String) at)).isAfter(Instant.now()));

		String abandoned = (String) rotate(both, incoming).get("id");
		deleteCa(rotateOnly, abandoned).expectStatus().isNoContent();
		client.get().uri("/v1/cas/" + abandoned).header("Authorization", "Bearer " + both).exchange().expectStatus()
				.isNotFound();

		step(both, original, "drain", Map.of("force", true)).expectStatus().isOk();
		deleteCa(rotateOnly, original).expectStatus().isForbidden();
		deleteCa(manageOnly, original).expectStatus().isNoContent();
	}

	/**
	 * The race the review found: an abandon reads the incoming CA, a promote
	 * commits it as active, then the abandon deletes. The delete is conditioned on
	 * the state and version it read, so it is refused and the kind keeps its one
	 * active CA.
	 */
	@Test
	void anAbandonThatLosesTheRaceToAPromoteIsRefusedAndOneActiveCaRemains() {
		CaConfig original = caConfigService
				.create(RACE_ACTOR, "ca-" + UUID.randomUUID(), "session", "local", "local:seed", "ecdsa-p256").block();
		CaConfig incoming = caConfigService.rotate(original.id(), RACE_ACTOR, null, null, null).block();

		Optional<CaConfig> readByTheAbandon = caConfigService.findForDelete(incoming.id()).block();
		rotationSteps.promote(incoming.id(), RACE_ACTOR).block();
		ApiProblemException refused = catchThrowableOfType(ApiProblemException.class,
				() -> caConfigService.delete(incoming.id(), readByTheAbandon, RACE_ACTOR).block());

		assertThat(refused.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(activeSessionCas()).containsExactly(incoming.id());
	}

	/**
	 * The other order: a promote has read the incoming CA, and the abandon commits
	 * first. The promote finds nothing to promote, and its transaction puts the
	 * demoted active CA back.
	 */
	@Test
	void aPromoteThatLosesTheRaceToAnAbandonRollsBackAndOneActiveCaRemains() {
		CaConfig original = caConfigService
				.create(RACE_ACTOR, "ca-" + UUID.randomUUID(), "session", "local", "local:seed", "ecdsa-p256").block();
		CaConfig incoming = caConfigService.rotate(original.id(), RACE_ACTOR, null, null, null).block();

		caConfigService.delete(incoming.id(), RACE_ACTOR).block();
		Throwable promote = catchThrowable(() -> rotationService.promote("session").block());

		assertThat(promote).isInstanceOf(CaRotationService.NothingToPromote.class);
		assertThat(activeSessionCas()).containsExactly(original.id());
	}

	@Test
	void theDatabaseRefusesToDeleteTheActiveCa() {
		CaConfig active = caConfigService
				.create(RACE_ACTOR, "ca-" + UUID.randomUUID(), "session", "local", "local:seed", "ecdsa-p256").block();

		assertThat(catchThrowable(() -> db.sql("DELETE FROM config.ca_config WHERE id = :id").bind("id", active.id())
				.fetch().rowsUpdated().block())).hasMessageContaining("cannot be deleted");
		assertThat(activeSessionCas()).containsExactly(active.id());
	}

	/**
	 * A rotation's incoming CA whose key material was deleted behind the API: the
	 * database refuses to make it active, and the promote says why, instead of
	 * reporting a concurrent change that no retry gets past.
	 */
	@Test
	void anIncomingCaWithoutItsKeyIsNotPromoted() {
		String token = tokenWith("svc-ca-nokey-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE,
				PlatformPermissions.CA_ROTATE);
		Map<String, Object> body = caBody("ca-" + UUID.randomUUID(), "session", "local", "local:seed", "ecdsa-p256");
		String original = create(token, body);
		String incoming = (String) rotate(token, original).get("id");
		Long deleted = ownerDb().sql("DELETE FROM runtime.ca_key_material WHERE ca_config_id = :id")
				.bind("id", UUID.fromString(incoming)).fetch().rowsUpdated().block();
		assertThat(deleted).isEqualTo(1L);

		String abandon = "DELETE /v1/cas/" + incoming;
		step(token, incoming, "promote", null).expectStatus().isEqualTo(409).expectBody().jsonPath("$.detail")
				.value(detail -> assertThat((String) detail).contains("has no key material").contains(abandon));
		assertThat(activeSessionCas()).containsExactly(UUID.fromString(original));
	}

	private List<UUID> activeSessionCas() {
		return caConfigs.findByCaKind("session").filter(ca -> "active".equals(ca.rotationState())).map(CaConfig::id)
				.collectList().block();
	}

	private WebTestClient.ResponseSpec deleteCa(String token, String id) {
		return client.delete().uri("/v1/cas/" + id).header("Authorization", "Bearer " + token).exchange();
	}

	private WebTestClient.ResponseSpec putKey(String token, String id, int version) {
		return client.put().uri("/v1/cas/" + id).header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(Map.of("backend", "local", "keyReference",
						"local:edited", "algorithm", "ecdsa-p256", "version", version))
				.exchange();
	}

	@Test
	void azureKeyvaultKeyReferenceRejectedAtTheWritePath() {
		String token = tokenWith("svc-ca-azkv-ref-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE);

		// No fourth path segment at all -> refused as version-less, not resolved to
		// whatever Key Vault would treat as "latest".
		client.post().uri("/v1/cas").header("Authorization", "Bearer " + token).contentType(MediaType.APPLICATION_JSON)
				.bodyValue(caBody("ca-" + UUID.randomUUID(), "user", "azure_keyvault",
						"https://sl.vault.azure.net/keys/session-ca", "ecdsa-p256"))
				.exchange().expectStatus().isEqualTo(422).expectBody().jsonPath("$.detail")
				.value(detail -> assertThat((String) detail).contains("version"));

		client.post().uri("/v1/cas").header("Authorization", "Bearer " + token).contentType(MediaType.APPLICATION_JSON)
				.bodyValue(caBody("ca-" + UUID.randomUUID(), "host", "azure_keyvault",
						"https://someone-elses-vault.vault.azure.net/keys/k/0123456789abcdef0123456789abcdef",
						"ecdsa-p256"))
				.exchange().expectStatus().isEqualTo(422).expectBody().jsonPath("$.detail")
				.value(detail -> assertThat((String) detail).contains("not the configured Key Vault"));
	}

	@Test
	void p521IsCreatableAndAlgorithmsOutsideTheContractAreRefused() {
		String token = tokenWith("svc-ca-alg-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE);

		client.post().uri("/v1/cas").header("Authorization", "Bearer " + token).contentType(MediaType.APPLICATION_JSON)
				.bodyValue(caBody("ca-" + UUID.randomUUID(), "user", "local", "local:p521", "ecdsa-p521")).exchange()
				.expectStatus().isCreated().expectBody().jsonPath("$.algorithm").isEqualTo("ecdsa-p521");

		// ed25519 and RSA left the CaAlgorithm enum: no backend signs them.
		for (String removed : List.of("ed25519", "rsa-2048", "rsa-4096")) {
			client.post().uri("/v1/cas").header("Authorization", "Bearer " + token)
					.contentType(MediaType.APPLICATION_JSON)
					.bodyValue(caBody("ca-" + UUID.randomUUID(), "host", "local", "local:x", removed)).exchange()
					.expectStatus().isBadRequest();
		}
	}

	@Test
	void deleteRefusesActiveButDeletesNonActive() {
		String token = tokenWith("svc-ca-del-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE);

		CaConfig expired = caConfigs.save(CaConfig.create("ca-exp-" + UUID.randomUUID(), "host", "local", "local:old",
				"ecdsa-p256", "expired", "default")).block();
		String activeId = create(token, caBody("ca-" + UUID.randomUUID(), "host", "local", "local:new", "ecdsa-p256"));

		client.delete().uri("/v1/cas/" + activeId).header("Authorization", "Bearer " + token).exchange().expectStatus()
				.isEqualTo(409);

		client.delete().uri("/v1/cas/" + expired.id()).header("Authorization", "Bearer " + token).exchange()
				.expectStatus().isNoContent();
		client.delete().uri("/v1/cas/" + expired.id()).header("Authorization", "Bearer " + token).exchange()
				.expectStatus().isNoContent();
		client.get().uri("/v1/cas/" + expired.id()).header("Authorization", "Bearer " + token).exchange().expectStatus()
				.isNotFound();
	}

	@Test
	void idempotencyKeyReplaysAndRejectsBodyChange() {
		String token = tokenWith("svc-ca-idem-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE);
		String name = "ca-" + UUID.randomUUID();
		String key = "idem-" + UUID.randomUUID();
		Map<String, Object> body = caBody(name, "user", "local", "local:idem", "ecdsa-p256");

		String firstId = client.post().uri("/v1/cas").header("Authorization", "Bearer " + token)
				.header("Idempotency-Key", key).contentType(MediaType.APPLICATION_JSON).bodyValue(body).exchange()
				.expectStatus().isCreated().returnResult(Map.class).getResponseBody().blockFirst().get("id").toString();

		// Same key + body -> the original response replayed (a real second create would
		// 409 on the active-per-kind index).
		String replayId = client.post().uri("/v1/cas").header("Authorization", "Bearer " + token)
				.header("Idempotency-Key", key).contentType(MediaType.APPLICATION_JSON).bodyValue(body).exchange()
				.expectStatus().isCreated().returnResult(Map.class).getResponseBody().blockFirst().get("id").toString();
		assertThat(replayId).isEqualTo(firstId);

		client.post().uri("/v1/cas").header("Authorization", "Bearer " + token).header("Idempotency-Key", key)
				.contentType(MediaType.APPLICATION_JSON)
				.bodyValue(caBody(name, "user", "local", "local:different", "ecdsa-p256")).exchange().expectStatus()
				.isEqualTo(422).expectBody().jsonPath("$.type")
				.isEqualTo("https://sessionlayer.github.io/problems/idempotency-key-conflict");
	}

	@Test
	void cursorPaginationReturnsAStableForwardCursor() {
		String token = tokenWith("svc-ca-page-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE);
		// Seed non-active rows (no active-per-kind constraint) so several CAs coexist.
		for (int i = 0; i < 3; i++) {
			caConfigs.save(CaConfig.create("ca-page-" + UUID.randomUUID(), "host", "local", "local:p" + i, "ecdsa-p256",
					"expired", "default")).block();
		}

		@SuppressWarnings("unchecked")
		Map<String, Object> page1 = client.get().uri("/v1/cas?limit=2").header("Authorization", "Bearer " + token)
				.exchange().expectStatus().isOk().returnResult(Map.class).getResponseBody().blockFirst();
		List<Map<String, Object>> items1 = (List<Map<String, Object>>) page1.get("items");
		assertThat(items1).hasSize(2);
		String next = (String) page1.get("nextCursor");
		assertThat(next).isNotBlank();

		@SuppressWarnings("unchecked")
		Map<String, Object> page2 = client.get().uri("/v1/cas?limit=2&cursor=" + next)
				.header("Authorization", "Bearer " + token).exchange().expectStatus().isOk().returnResult(Map.class)
				.getResponseBody().blockFirst();
		List<Map<String, Object>> items2 = (List<Map<String, Object>>) page2.get("items");
		assertThat(items2).isNotEmpty();
		List<Object> ids1 = items1.stream().map(m -> m.get("id")).toList();
		assertThat(items2.stream().map(m -> m.get("id"))).noneMatch(ids1::contains);

		client.get().uri("/v1/cas?cursor=not-a-cursor").header("Authorization", "Bearer " + token).exchange()
				.expectStatus().isBadRequest();
	}

	@Test
	void rotateStopsAtIncomingWithoutLeakingPrivateMaterial() {
		String admin = "svc-ca-rotate-" + UUID.randomUUID();
		String token = tokenWith(admin, PlatformPermissions.CA_MANAGE, PlatformPermissions.CA_ROTATE);
		String id = create(token, caBody("ca-" + UUID.randomUUID(), "session", "local", "local:seed", "ecdsa-p256"));

		Map<?, ?> incoming = rotate(token, id);

		assertThat(incoming.get("caKind")).isEqualTo("session");
		assertThat(incoming.get("rotationState")).isEqualTo("incoming");
		assertThat(incoming.get("id")).isNotEqualTo(id);
		assertThat(incoming.get("trustedSince")).isEqualTo(incoming.get("createdAt"));
		assertThat((String) incoming.get("keyReference")).doesNotContain("PRIVATE KEY");
		client.get().uri("/v1/cas/" + id).header("Authorization", "Bearer " + token).exchange().expectStatus().isOk()
				.expectBody().jsonPath("$.rotationState").isEqualTo("active");
		List<AuditEvent> audit = auditEvents.findByActor(Identities.serviceAccount(admin)).collectList().block();
		assertThat(audit).anySatisfy(e -> assertThat(e.action()).isEqualTo("ca.rotate"));

		// One incoming CA per kind: the refusal names the pending CA and both ways out.
		client.post().uri("/v1/cas/" + id + "/rotate").header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(Map.of()).exchange().expectStatus().isEqualTo(409)
				.expectBody().jsonPath("$.detail").value(detail -> assertThat((String) detail)
						.contains("/v1/cas/" + incoming.get("id") + "/promote").contains("DELETE"));

		String manageOnly = tokenWith("svc-ca-mng2-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE);
		client.post().uri("/v1/cas/" + id + "/rotate").header("Authorization", "Bearer " + manageOnly)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(Map.of()).exchange().expectStatus().isForbidden();
	}

	@Test
	void promoteAndDrainFinishARotationAndAreAudited() {
		String admin = "svc-ca-steps-" + UUID.randomUUID();
		String token = tokenWith(admin, PlatformPermissions.CA_MANAGE, PlatformPermissions.CA_ROTATE);
		String original = create(token,
				caBody("ca-" + UUID.randomUUID(), "session", "local", "local:seed", "ecdsa-p256"));
		String incoming = (String) rotate(token, original).get("id");

		String manageOnly = tokenWith("svc-ca-mng3-" + UUID.randomUUID(), PlatformPermissions.CA_MANAGE);
		step(manageOnly, incoming, "promote", null).expectStatus().isForbidden();
		step(token, original, "promote", null).expectStatus().isEqualTo(409);
		step(token, incoming, "drain", null).expectStatus().isEqualTo(409);

		step(token, incoming, "promote", null).expectStatus().isOk().expectBody().jsonPath("$.rotationState")
				.isEqualTo("active").jsonPath("$.trustedSince").isNotEmpty();
		client.get().uri("/v1/cas/" + original).header("Authorization", "Bearer " + token).exchange().expectStatus()
				.isOk().expectBody().jsonPath("$.rotationState").isEqualTo("outgoing");
		step(token, incoming, "promote", null).expectStatus().isEqualTo(409);

		// Session certificates the outgoing key signed live 5 minutes from the promote.
		step(token, original, "drain", Map.of()).expectStatus().isEqualTo(409).expectBody().jsonPath("$.detail")
				.value(detail -> assertThat((String) detail).contains("can be drained from").contains("force"));
		step(manageOnly, original, "drain", Map.of("force", true)).expectStatus().isForbidden();
		step(token, original, "drain", Map.of("force", true)).expectStatus().isOk().expectBody()
				.jsonPath("$.rotationState").isEqualTo("expired");
		step(token, original, "drain", Map.of("force", true)).expectStatus().isEqualTo(409);

		List<AuditEvent> audit = auditEvents.findByActor(Identities.serviceAccount(admin)).collectList().block();
		assertThat(audit).anySatisfy(e -> {
			assertThat(e.action()).isEqualTo("ca.promote");
			assertThat(e.subject()).isEqualTo(incoming);
			assertThat(e.detail().toString()).contains("incomingTrustedForSeconds");
		}).anySatisfy(e -> {
			assertThat(e.action()).isEqualTo("ca.drain");
			assertThat(e.subject()).isEqualTo(original);
			assertThat(e.detail().toString()).contains("forced");
		});
	}

	private Map<?, ?> rotate(String token, String id) {
		return client.post().uri("/v1/cas/" + id + "/rotate").header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(Map.of()).exchange().expectStatus().isOk()
				.expectBody(Map.class).returnResult().getResponseBody();
	}

	private WebTestClient.ResponseSpec step(String token, String id, String step, Map<String, Object> body) {
		WebTestClient.RequestBodySpec request = client.post().uri("/v1/cas/" + id + "/" + step).header("Authorization",
				"Bearer " + token);
		return body == null
				? request.exchange()
				: request.contentType(MediaType.APPLICATION_JSON).bodyValue(body).exchange();
	}

	private String create(String token, Map<String, Object> body) {
		return client.post().uri("/v1/cas").header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(body).exchange().expectStatus().isCreated()
				.returnResult(Map.class).getResponseBody().blockFirst().get("id").toString();
	}
}
