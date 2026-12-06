package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import io.r2dbc.spi.Connection;
import io.r2dbc.spi.ConnectionFactory;
import io.sessionlayer.controlplane.authz.Identities;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.AbstractConfigApiIT;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.web.reactive.server.WebTestClient;
import reactor.core.publisher.Mono;

/**
 * Offboarding revokes every live pin of one identity in one call, whatever
 * spelling the admin types, and leaves everyone else's pins alone.
 */
class PinRevocationByIdentityIT extends AbstractConfigApiIT {

	@Autowired
	private DatabaseClient db;
	@Autowired
	private ConnectionFactory connectionFactory;

	@Test
	void everyLivePinOfTheIdentityIsRevokedInAnySpelling() {
		String admin = "svc-offboard-" + UUID.randomUUID();
		String token = tokenWith(admin, PlatformPermissions.USER_MANAGE);
		String leaver = "leaver-" + UUID.randomUUID() + "@corp.example";
		String colleague = "stays-" + UUID.randomUUID() + "@corp.example";
		createPin(token, leaver);
		createPin(token, leaver.toUpperCase(Locale.ROOT));
		createPin(token, colleague);
		insertExpiredPin(leaver);

		revoke(token, "Leaver" + leaver.substring("leaver".length())).expectStatus().isOk().expectBody()
				.jsonPath("$.identity").isEqualTo(leaver).jsonPath("$.revokedCount").isEqualTo(2);

		assertThat(pinIdentities(token, leaver)).isEmpty();
		assertThat(pinIdentities(token, colleague)).containsExactly(colleague);
		List<AuditEvent> audit = auditEvents.findByActor(Identities.serviceAccount(admin)).collectList().block()
				.stream().filter(e -> e.action().equals("pin.revoke") && leaver.equals(e.subject())).toList();
		// One row per revoked pin, naming it, and the summary.
		assertThat(audit).filteredOn(e -> e.detail().has("pin_id")).hasSize(2)
				.allSatisfy(e -> assertThat(e.detail().path("fingerprint").asString()).startsWith("SHA256:"));
		assertThat(audit).filteredOn(e -> e.detail().has("revoked_count")).singleElement()
				.satisfies(e -> assertThat(e.detail().path("revoked_count").asString()).isEqualTo("2"));

		revoke(token, leaver).expectStatus().isOk().expectBody().jsonPath("$.revokedCount").isEqualTo(0);
	}

	/**
	 * A reissue in flight when the bulk revoke runs (an admin re-pinning the same
	 * key, or a login's auto-pin) cannot leave the batch half done or the pin live:
	 * the revoke waits for it, re-checks the row, and revokes and audits every pin
	 * in one transaction.
	 */
	@Test
	void aReissueInFlightCannotSurviveTheRevoke() throws Exception {
		String admin = "svc-offboard-race-" + UUID.randomUUID();
		String token = tokenWith(admin, PlatformPermissions.USER_MANAGE);
		String leaver = "racer-" + UUID.randomUUID() + "@corp.example";
		for (int i = 0; i < 3; i++) {
			createPin(token, leaver);
		}
		UUID contended = db.sql("SELECT id FROM runtime.pin WHERE identity = :identity LIMIT 1")
				.bind("identity", leaver).map(row -> row.get(0, UUID.class)).one().block();

		Connection reissuer = Mono.from(connectionFactory.create()).block();
		try {
			Mono.from(reissuer.beginTransaction()).block();
			Mono.from(reissuer
					.createStatement("UPDATE runtime.pin SET expires_at = now() + interval '2 hours',"
							+ " revoked_at = NULL, version = version + 1 WHERE id = $1")
					.bind("$1", contended).execute()).flatMap(result -> Mono.from(result.getRowsUpdated())).block();

			CompletableFuture<Integer> revoked = CompletableFuture
					.supplyAsync(() -> ((Number) revoke(token, leaver).expectStatus().isOk().expectBody(Map.class)
							.returnResult().getResponseBody().get("revokedCount")).intValue());
			awaitBlockedOnTheReissue();
			Mono.from(reissuer.commitTransaction()).block();

			assertThat(revoked.get(30, TimeUnit.SECONDS)).isEqualTo(3);
		} finally {
			Mono.from(reissuer.close()).block();
		}
		assertThat(pinIdentities(token, leaver)).isEmpty();
		assertThat(auditEvents.findByActor(Identities.serviceAccount(admin)).collectList().block())
				.filteredOn(e -> e.action().equals("pin.revoke") && e.detail().has("pin_id"))
				.extracting(e -> e.detail().path("pin_id").asString()).hasSize(3).contains(contended.toString());
	}

	/** As on every pin write, a spelling that could pass for another is refused. */
	@Test
	void aSpellingThatCouldPassForAnotherIsRefused() {
		String token = tokenWith("svc-offboard-kelvin-" + UUID.randomUUID(), PlatformPermissions.USER_MANAGE);
		String kate = "kate-" + UUID.randomUUID() + "@corp.example";
		createPin(token, kate);

		revoke(token, "\u212A" + kate.substring(1)).expectStatus().isBadRequest();
		assertThat(pinIdentities(token, kate)).containsExactly(kate);
	}

	// The revoke's write to the contended pin is waiting on the reissue's row lock.
	private void awaitBlockedOnTheReissue() throws InterruptedException {
		for (int i = 0; i < 200; i++) {
			Long waiting = db
					.sql("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'"
							+ " AND query LIKE 'UPDATE runtime.pin %'")
					.map(row -> row.get(0, Long.class)).one().block();
			if (waiting != null && waiting > 0) {
				return;
			}
			Thread.sleep(50);
		}
		throw new AssertionError("the bulk revoke never waited on the reissue's row lock");
	}

	@Test
	void revokingNeedsUserManageAndAnIdentity() {
		String manager = tokenWith("svc-offboard-" + UUID.randomUUID(), PlatformPermissions.USER_MANAGE);
		String bystander = tokenWith("svc-offboard-none-" + UUID.randomUUID());
		String person = "kept-" + UUID.randomUUID() + "@corp.example";
		createPin(manager, person);

		revoke(bystander, person).expectStatus().isForbidden();
		assertThat(pinIdentities(manager, person)).containsExactly(person);

		revoke(manager, " ").expectStatus().isBadRequest();
		client.delete().uri("/v1/pins").header("Authorization", "Bearer " + manager).exchange().expectStatus()
				.isBadRequest();
	}

	private WebTestClient.ResponseSpec revoke(String token, String identity) {
		return client.delete().uri(b -> b.path("/v1/pins").queryParam("identity", "{identity}").build(identity))
				.header("Authorization", "Bearer " + token).exchange();
	}

	private void createPin(String token, String identity) {
		client.post().uri("/v1/pins").header("Authorization", "Bearer " + token).contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("fingerprint", "SHA256:" + UUID.randomUUID(), "identity", identity, "principals",
						List.of("deploy"), "ttlSeconds", 3600))
				.exchange().expectStatus().isCreated();
	}

	private void insertExpiredPin(String identity) {
		UUID id = UUID.randomUUID();
		db.sql("INSERT INTO runtime.pin (id, fingerprint, identity, principals, expires_at)"
				+ " VALUES (:id, :fp, :identity, ARRAY['deploy'], now() - interval '1 minute')").bind("id", id)
				.bind("fp", "SHA256:" + id).bind("identity", identity).fetch().rowsUpdated().block();
	}

	@SuppressWarnings("unchecked")
	private List<String> pinIdentities(String token, String identity) {
		Map<?, ?> body = client.get().uri(b -> b.path("/v1/pins").queryParam("identity", "{identity}").build(identity))
				.header("Authorization", "Bearer " + token).exchange().expectStatus().isOk().expectBody(Map.class)
				.returnResult().getResponseBody();
		List<Map<String, Object>> pins = (List<Map<String, Object>>) body.get("pins");
		return pins.stream().map(pin -> (String) pin.get("identity")).toList();
	}
}
