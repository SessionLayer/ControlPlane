package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.pin.PinService;
import io.sessionlayer.controlplane.support.AbstractAuthIT;
import io.sessionlayer.controlplane.support.StubIdp;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.reactive.function.BodyInserters;

/**
 * OIDC Back-Channel Logout 1.0 as an IdP sends it: a form-encoded POST of
 * {@code logout_token} (§2.5). Every refusal is checked against a pin that must
 * survive it, and every acceptance against the pin it must revoke.
 */
@AutoConfigureWebTestClient
class BackchannelLogoutIT extends AbstractAuthIT {

	private static final String CLIENT_ID = "sessionlayer-cp";
	private static final String LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";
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
	PinService pinService;
	@Autowired
	WebTestClient client;

	@Test
	void aValidLogoutTokenRevokesTheIdentitysPins() {
		String email = pinned();

		post(logoutToken(email, UUID.randomUUID().toString(), true)).expectStatus().isOk();

		assertThat(pinService.listActive(email).collectList().block()).isEmpty();
	}

	/**
	 * §2.6: a logout token MUST NOT carry a nonce and MUST carry the logout event,
	 * so an ID token (which has the first and lacks the second) is refused.
	 */
	@Test
	void anIdTokenUsedAsALogoutTokenIsRefused() {
		String email = pinned();
		Map<String, Object> claims = new HashMap<>(verified(email));
		claims.put("nonce", "n-" + UUID.randomUUID());
		claims.put("jti", UUID.randomUUID().toString());

		post(IDP.token("sub-" + UUID.randomUUID(), claims, CLIENT_ID, Instant.now().plusSeconds(120))).expectStatus()
				.isBadRequest();

		assertThat(pinService.listActive(email).collectList().block()).hasSize(1);
	}

	/** §2.6: a jti already received is refused, even for pins created since. */
	@Test
	void aReplayedLogoutTokenIsRefused() {
		String email = pinned();
		String token = logoutToken(email, UUID.randomUUID().toString(), true);
		post(token).expectStatus().isOk();
		pinService.create("SHA256:" + UUID.randomUUID(), email, null, List.of("deploy"), 600, "test").block();

		post(token).expectStatus().isBadRequest();

		assertThat(pinService.listActive(email).collectList().block()).hasSize(1);
	}

	/** §2.4: jti is REQUIRED. */
	@Test
	void aLogoutTokenWithoutAJtiIsRefused() {
		String email = pinned();

		post(logoutToken(email, null, true)).expectStatus().isBadRequest();

		assertThat(pinService.listActive(email).collectList().block()).hasSize(1);
	}

	@Test
	void aLogoutTokenWithoutTheLogoutEventIsRefused() {
		String email = pinned();

		post(logoutToken(email, UUID.randomUUID().toString(), false)).expectStatus().isBadRequest();

		assertThat(pinService.listActive(email).collectList().block()).hasSize(1);
	}

	@Test
	void aMissingOrUnsignedTokenIsRefused() {
		client.post().uri("/v1/auth/backchannel-logout").contentType(MediaType.APPLICATION_FORM_URLENCODED)
				.body(BodyInserters.fromFormData("other", "x")).exchange().expectStatus().isBadRequest();
		post("not.a.jwt").expectStatus().isBadRequest();
	}

	/**
	 * §2.8: the response SHOULD carry {@code Cache-Control: no-store}, so that no
	 * cached answer stands in for a later logout. The security headers supply it on
	 * every answer; an acceptance and a refusal are both checked so that it is not
	 * lost if those headers are ever customized.
	 */
	@Test
	void everyAnswerIsMarkedNoStore() {
		expectNoStore(post(logoutToken(pinned(), UUID.randomUUID().toString(), true)).expectStatus().isOk());
		expectNoStore(post("not.a.jwt").expectStatus().isBadRequest());
	}

	private static void expectNoStore(WebTestClient.ResponseSpec response) {
		response.expectHeader().value(HttpHeaders.CACHE_CONTROL,
				value -> assertThat(value.split(",")).extracting(String::trim).contains("no-store"));
	}

	/**
	 * §2.8: a refusal that carries a body MUST carry an {@code error} member. Each
	 * kind of refusal, a missing token, one that does not parse, and an ID token
	 * posing as a logout token, answers the same problem document with
	 * {@code error: invalid_request}, saying nothing about which check failed.
	 */
	@Test
	void everyRefusalCarriesTheOidcErrorMember() {
		Map<String, Object> claims = new HashMap<>(verified(pinned()));
		claims.put("nonce", "n-" + UUID.randomUUID());
		String idToken = IDP.token("sub-" + UUID.randomUUID(), claims, CLIENT_ID, Instant.now().plusSeconds(120));
		for (WebTestClient.ResponseSpec refusal : List
				.of(client.post().uri("/v1/auth/backchannel-logout").contentType(MediaType.APPLICATION_FORM_URLENCODED)
						.body(BodyInserters.fromFormData("other", "x")).exchange(), post("not.a.jwt"), post(idToken))) {
			refusal.expectStatus().isBadRequest().expectHeader()
					.contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON).expectBody().jsonPath("$.error")
					.isEqualTo("invalid_request").jsonPath("$.type").isEqualTo("about:blank").jsonPath("$.status")
					.isEqualTo(400).jsonPath("$.detail").doesNotExist();
		}
	}

	/**
	 * However the token is malformed (rc.1 answered two of these shapes 500), the
	 * refusal is the same 400 problem marked no-store, and nothing is revoked.
	 */
	@ParameterizedTest
	@MethodSource("io.sessionlayer.controlplane.web.MalformedLogoutTokens#all")
	void aMalformedTokenIsRefusedAndRevokesNothing(String token) {
		String email = pinned();

		WebTestClient.ResponseSpec refusal = post(token).expectStatus().isBadRequest();

		expectNoStore(refusal);
		refusal.expectHeader().contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON).expectBody()
				.jsonPath("$.error").isEqualTo("invalid_request").jsonPath("$.detail").doesNotExist();
		assertThat(pinService.listActive(email).collectList().block()).hasSize(1);
	}

	private String pinned() {
		String email = "logout-" + UUID.randomUUID() + "@corp.example";
		pinService.create("SHA256:" + UUID.randomUUID(), email, null, List.of("deploy"), 600, "test").block();
		return email;
	}

	private static Map<String, Object> verified(String email) {
		return Map.of("email", email, "email_verified", true);
	}

	private static String logoutToken(String email, String jti, boolean withEvent) {
		Map<String, Object> claims = new HashMap<>(verified(email));
		claims.put("sid", "sid-" + UUID.randomUUID());
		if (jti != null) {
			claims.put("jti", jti);
		}
		if (withEvent) {
			claims.put("events", Map.of(LOGOUT_EVENT, Map.of()));
		}
		return IDP.token("sub-" + UUID.randomUUID(), claims, CLIENT_ID, Instant.now().plusSeconds(120));
	}

	private WebTestClient.ResponseSpec post(String logoutToken) {
		return client.post().uri("/v1/auth/backchannel-logout").contentType(MediaType.APPLICATION_FORM_URLENCODED)
				.body(BodyInserters.fromFormData("logout_token", logoutToken)).exchange();
	}
}
