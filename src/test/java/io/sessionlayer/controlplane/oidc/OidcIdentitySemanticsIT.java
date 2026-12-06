package io.sessionlayer.controlplane.oidc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sessionlayer.controlplane.auth.Secrets;
import io.sessionlayer.controlplane.pin.PinService;
import io.sessionlayer.controlplane.support.AbstractAuthIT;
import io.sessionlayer.controlplane.support.StubIdp;
import java.net.URI;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * {@code identity-claim=email} (the default) end to end: the browser sign-in,
 * an IdP bearer token on the REST API, and a back-channel logout all key the
 * principal by a verified email and never by {@code sub}.
 */
@AutoConfigureWebTestClient
class OidcIdentitySemanticsIT extends AbstractAuthIT {

	private static final String CLIENT_ID = "sessionlayer-cp";
	private static final StubIdp IDP;
	static {
		try {
			IDP = new StubIdp(CLIENT_ID);
		} catch (Exception e) {
			throw new ExceptionInInitializerError(e);
		}
	}

	@DynamicPropertySource
	static void oidc(DynamicPropertyRegistry registry) {
		registry.add("sessionlayer.oidc.enabled", () -> "true");
		registry.add("sessionlayer.oidc.issuer", IDP::issuer);
		registry.add("sessionlayer.oidc.client-id", () -> CLIENT_ID);
		registry.add("sessionlayer.oidc.redirect-uri", () -> "http://cp.example/v1/auth/callback");
	}

	@Autowired
	OidcRpService oidcRpService;
	@Autowired
	PinService pinService;
	@Autowired
	DatabaseClient db;
	@Autowired
	WebTestClient client;

	@Test
	void anUnverifiedEmailFailsTheSignInAndIsAudited() {
		Map<String, String> params = begin();
		String code = "code-" + UUID.randomUUID();
		IDP.registerCode(code, "sub-mallory", Map.of("email", "mallory@corp.example"), CLIENT_ID, params.get("nonce"),
				Instant.now().plusSeconds(300));

		assertThatThrownBy(() -> oidcRpService.handleCallback(code, params.get("state"), "203.0.113.5").block())
				.isInstanceOfSatisfying(IdTokenValidator.InvalidIdToken.class, invalid -> assertThat(invalid.reason())
						.isEqualTo(IdTokenValidator.InvalidIdToken.EMAIL_NOT_VERIFIED));
		assertThat(loginStatus(params)).isEqualTo("failed");
		assertThat(latestDeniedLoginReason()).isEqualTo("email_not_verified");
	}

	@Test
	void aMissingEmailFailsTheSignInAndIsAuditedRatherThanBecomingTheSub() {
		Map<String, String> params = begin();
		String code = "code-" + UUID.randomUUID();
		IDP.registerCode(code, "sub-no-email", Map.of(), CLIENT_ID, params.get("nonce"),
				Instant.now().plusSeconds(300));

		assertThatThrownBy(() -> oidcRpService.handleCallback(code, params.get("state"), "203.0.113.5").block())
				.isInstanceOfSatisfying(IdTokenValidator.InvalidIdToken.class, invalid -> assertThat(invalid.reason())
						.isEqualTo(IdTokenValidator.InvalidIdToken.IDENTITY_CLAIM_MISSING));
		assertThat(latestDeniedLoginReason()).isEqualTo("identity_claim_missing");
		assertThat(db.sql("SELECT count(*) FROM runtime.audit_event WHERE action = 'oidc.login' AND actor = :sub")
				.bind("sub", "sub-no-email").map(row -> row.get(0, Long.class)).one().block()).isZero();
	}

	@Test
	void theCallbackPageSaysWhyTheSignInWasRefused() {
		Map<String, String> params = begin();
		String code = "code-" + UUID.randomUUID();
		IDP.registerCode(code, "sub-page", Map.of("email", "page@corp.example", "email_verified", false), CLIENT_ID,
				params.get("nonce"), Instant.now().plusSeconds(300));

		client.get().uri("/v1/auth/callback?code={code}&state={state}", code, params.get("state")).exchange()
				.expectStatus().isBadRequest().expectBody(String.class)
				.value(body -> assertThat(body).contains("did not confirm that your email address is verified"));
	}

	@Test
	void aVerifiedEmailSignsIn() {
		Map<String, String> params = begin();
		String code = "code-" + UUID.randomUUID();
		IDP.registerCode(code, "sub-ok", "ok@corp.example", List.of(), CLIENT_ID, params.get("nonce"),
				Instant.now().plusSeconds(300));

		assertThat(oidcRpService.handleCallback(code, params.get("state"), "203.0.113.5").block().identity())
				.isEqualTo("ok@corp.example");
	}

	/** One person, one principal: the email is case-folded and composed (W-132). */
	@Test
	void aMixedCaseEmailSignsInUnderItsCanonicalSpelling() {
		Map<String, String> params = begin();
		String code = "code-" + UUID.randomUUID();
		IDP.registerCode(code, "sub-mixed", "Erin.Ren\u0065\u0301@Corp.Example", List.of(), CLIENT_ID,
				params.get("nonce"), Instant.now().plusSeconds(300));

		assertThat(oidcRpService.handleCallback(code, params.get("state"), "203.0.113.5").block().identity())
				.isEqualTo("erin.ren\u00e9@corp.example");
	}

	/**
	 * KELVIN SIGN lower-cases to ASCII k, so folding it would sign this user in as
	 * kate. A verified address that could pass for another is refused instead.
	 */
	@Test
	void aVerifiedEmailThatFoldsToAnotherPersonIsRefusedAndAudited() {
		Map<String, String> params = begin();
		String code = "code-" + UUID.randomUUID();
		IDP.registerCode(code, "sub-kelvin", "\u212Aate@corp.example", List.of(), CLIENT_ID, params.get("nonce"),
				Instant.now().plusSeconds(300));

		assertThatThrownBy(() -> oidcRpService.handleCallback(code, params.get("state"), "203.0.113.5").block())
				.isInstanceOfSatisfying(IdTokenValidator.InvalidIdToken.class, invalid -> assertThat(invalid.reason())
						.isEqualTo(IdTokenValidator.InvalidIdToken.IDENTITY_NOT_ACCEPTED));
		assertThat(loginStatus(params)).isEqualTo("failed");
		assertThat(latestDeniedLoginReason()).isEqualTo("identity_not_accepted");
	}

	/**
	 * An admin-written identity is held to the sign-in rules: a pin for a KELVIN
	 * spelling or a malformed service-account principal names no one and is
	 * refused, while sa:<name> pins a machine.
	 */
	@Test
	void aPinIsHeldToTheSignInRules() {
		String tag = UUID.randomUUID().toString();
		assertThatThrownBy(() -> pinService.create("SHA256:" + UUID.randomUUID(), "\u212Aate-" + tag + "@corp.example",
				null, List.of("deploy"), 600, "test").block()).isInstanceOf(IllegalArgumentException.class);
		assertThatThrownBy(() -> pinService
				.create("SHA256:" + UUID.randomUUID(), "SA:robot-" + tag, null, List.of("deploy"), 600, "test").block())
				.isInstanceOf(IllegalArgumentException.class);
		assertThat(pinService
				.create("SHA256:" + UUID.randomUUID(), "sa:robot-" + tag, null, List.of("deploy"), 600, "test").block()
				.identity()).isEqualTo("sa:robot-" + tag);
	}

	/** A pin an admin created under one spelling is the same principal's pin. */
	@Test
	void aPinCreatedUnderAnotherSpellingIsRevokedWithTheCanonicalOne() {
		String local = "gina-" + UUID.randomUUID();
		pinService.create("SHA256:" + UUID.randomUUID(), local.toUpperCase(Locale.ROOT) + "@Corp.Example", null,
				List.of("deploy"), 600, "test").block();

		logout("sub-" + UUID.randomUUID(), Map.of("email", local + "@corp.example", "email_verified", true))
				.expectStatus().isOk();

		assertThat(pinService.listActive(local + "@CORP.example").collectList().block()).isEmpty();
	}

	/**
	 * The REST API takes the IdP's ID token as a bearer under the same rules, and a
	 * token it refuses is a 401 rather than a 500. A verified one authenticates and
	 * then meets RBAC (403: no grant).
	 */
	@Test
	void anIdpBearerIsHeldToTheSameRules() {
		Instant exp = Instant.now().plusSeconds(300);

		pins(IDP.token("sub-b1", Map.of("email", "bob@corp.example"), CLIENT_ID, exp)).expectStatus().isUnauthorized();
		pins(IDP.token("sub-b2", Map.of(), CLIENT_ID, exp)).expectStatus().isUnauthorized();
		pins(IDP.token("sub-b3", Map.of("email", "bob@corp.example", "email_verified", true), CLIENT_ID, exp))
				.expectStatus().isForbidden();
	}

	/**
	 * A logout token names its user by {@code sub}; pins are keyed by email. A pin
	 * held under a name equal to that {@code sub} must not be revoked by it, and
	 * the IdP is told the logout failed.
	 */
	@Test
	void aLogoutTokenWithoutTheIdentityClaimRevokesNothing() {
		String sub = "sub-" + UUID.randomUUID();
		pinService.create("SHA256:" + UUID.randomUUID(), sub, null, List.of("deploy"), 600, "test").block();

		logout(sub, Map.of()).expectStatus().isBadRequest();

		assertThat(pinService.listActive(sub).collectList().block()).hasSize(1);
	}

	@Test
	void aLogoutTokenNamingAVerifiedEmailRevokesThatEmailsPins() {
		String email = "carol-" + UUID.randomUUID() + "@corp.example";
		pinService.create("SHA256:" + UUID.randomUUID(), email, null, List.of("deploy"), 600, "test").block();

		logout("sub-" + UUID.randomUUID(), Map.of("email", email, "email_verified", true)).expectStatus().isOk();

		assertThat(pinService.listActive(email).collectList().block()).isEmpty();
	}

	/**
	 * Revoking by an address the IdP does not vouch for would let one IdP user
	 * revoke another's pins: the same rule as a sign-in applies.
	 */
	@Test
	void aLogoutTokenNamingAnUnverifiedEmailRevokesNothing() {
		String email = "dan-" + UUID.randomUUID() + "@corp.example";
		pinService.create("SHA256:" + UUID.randomUUID(), email, null, List.of("deploy"), 600, "test").block();

		logout("sub-" + UUID.randomUUID(), Map.of("email", email, "email_verified", false)).expectStatus()
				.isBadRequest();
		logout("sub-" + UUID.randomUUID(), Map.of("email", email)).expectStatus().isBadRequest();

		assertThat(pinService.listActive(email).collectList().block()).hasSize(1);
	}

	private Map<String, String> begin() {
		String authorizeUrl = oidcRpService.beginLogin("web_login", null, "203.0.113.5").block();
		return UriComponentsBuilder.fromUri(URI.create(authorizeUrl)).build().getQueryParams().toSingleValueMap();
	}

	private String loginStatus(Map<String, String> params) {
		return db.sql("SELECT status FROM runtime.oidc_login WHERE state_hash = :hash")
				.bind("hash", Secrets.sha256Hex(params.get("state"))).map(row -> row.get(0, String.class)).one()
				.block();
	}

	private String latestDeniedLoginReason() {
		return db
				.sql("SELECT detail->>'reason' FROM runtime.audit_event WHERE action = 'oidc.login'"
						+ " AND outcome = 'denied' ORDER BY seq DESC LIMIT 1")
				.map(row -> row.get(0, String.class)).one().block();
	}

	private WebTestClient.ResponseSpec pins(String bearer) {
		return client.get().uri("/v1/pins?identity=nobody").header(HttpHeaders.AUTHORIZATION, "Bearer " + bearer)
				.exchange();
	}

	private WebTestClient.ResponseSpec logout(String sub, Map<String, Object> identityClaims) {
		Map<String, Object> claims = new HashMap<>(identityClaims);
		claims.put("events", Map.of("http://schemas.openid.net/event/backchannel-logout", Map.of()));
		claims.put("jti", UUID.randomUUID().toString());
		claims.put("sid", "sid-" + UUID.randomUUID());
		String token = IDP.token(sub, claims, CLIENT_ID, Instant.now().plusSeconds(120));
		return client.post().uri("/v1/auth/backchannel-logout").contentType(MediaType.APPLICATION_FORM_URLENCODED)
				.body(BodyInserters.fromFormData("logout_token", token)).exchange();
	}
}
