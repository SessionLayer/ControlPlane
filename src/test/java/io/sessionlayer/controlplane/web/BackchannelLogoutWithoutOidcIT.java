package io.sessionlayer.controlplane.web;

import io.sessionlayer.controlplane.support.AbstractAuthIT;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webtestclient.autoconfigure.AutoConfigureWebTestClient;
import org.springframework.http.MediaType;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.reactive.function.BodyInserters;

/**
 * With OIDC off there is no identity provider to send a back-channel logout and
 * no issuer to validate one against, so the route is not served, as the sign-in
 * pages are not. Whatever is posted, the answer is the same 404 problem, never
 * a 500 from a validation that cannot start.
 */
@AutoConfigureWebTestClient
class BackchannelLogoutWithoutOidcIT extends AbstractAuthIT {

	private static final String PATH = "/v1/auth/backchannel-logout";

	@Autowired
	WebTestClient client;

	@ParameterizedTest
	@MethodSource("io.sessionlayer.controlplane.web.MalformedLogoutTokens#all")
	void aLogoutTokenIsAnsweredNotFound(String token) {
		expectNotServed(post(token));
	}

	@Test
	void aPostWithoutATokenIsAnsweredNotFound() {
		expectNotServed(client.post().uri(PATH).exchange());
	}

	private static void expectNotServed(WebTestClient.ResponseSpec response) {
		response.expectStatus().isNotFound().expectHeader()
				.contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON).expectBody().jsonPath("$.status")
				.isEqualTo(404).jsonPath("$.type").isEqualTo("about:blank").jsonPath("$.detail").doesNotExist();
	}

	private WebTestClient.ResponseSpec post(String logoutToken) {
		return client.post().uri(PATH).contentType(MediaType.APPLICATION_FORM_URLENCODED)
				.body(BodyInserters.fromFormData("logout_token", logoutToken)).exchange();
	}
}
