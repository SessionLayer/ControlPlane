package io.sessionlayer.controlplane.web;

import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.AbstractConfigApiIT;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.reactive.server.WebTestClient;

/**
 * W-30: every error the REST API returns is an RFC 9457 problem document,
 * whichever layer produced it - the security chain, a controller's bare status,
 * a controller advice, or the framework itself - with {@code about:blank} for
 * the generic statuses and the catalogued types for the two kinds of 422.
 */
class ProblemDetailsIT extends AbstractConfigApiIT {

	private static final String VALIDATION = "https://sessionlayer.github.io/problems/validation-error";
	private static final String IDEMPOTENCY = "https://sessionlayer.github.io/problems/idempotency-key-conflict";

	@Test
	void unauthenticatedRequestsGetA401ProblemWithTheBearerChallenge() {
		expectProblem(client.get().uri("/v1/rules").exchange(), 401, "about:blank", "Unauthorized").expectHeader()
				.value(HttpHeaders.WWW_AUTHENTICATE,
						challenge -> org.assertj.core.api.Assertions.assertThat(challenge).startsWith("Bearer"));
		expectProblem(client.get().uri("/v1/rules").header("Authorization", "Bearer not-a-token").exchange(), 401,
				"about:blank", "Unauthorized");
	}

	@Test
	void missingPermissionsAre403Problems() {
		String none = tokenWith("svc-pd-none-" + UUID.randomUUID());
		expectProblem(client.get().uri("/v1/rules").header("Authorization", "Bearer " + none).exchange(), 403,
				"about:blank", "Forbidden");
		// The metrics endpoint is gated by the security chain, not a controller.
		expectProblem(client.get().uri("/actuator/prometheus").header("Authorization", "Bearer " + none).exchange(),
				403, "about:blank", "Forbidden");
	}

	@Test
	void notFoundIsA404ProblemFromEveryLayer() {
		String token = tokenWith("svc-pd-404-" + UUID.randomUUID(), PlatformPermissions.RBAC_READ,
				PlatformPermissions.USER_MANAGE);
		// a controller advice
		expectProblem(client.get().uri("/v1/rules/" + UUID.randomUUID()).header("Authorization", "Bearer " + token)
				.exchange(), 404, "about:blank", "Not Found");
		// a controller returning a bare status
		expectProblem(client.delete().uri("/v1/pins/" + UUID.randomUUID()).header("Authorization", "Bearer " + token)
				.exchange(), 404, "about:blank", "Not Found");
		// no route at all
		expectProblem(client.get().uri("/v1/no-such-resource").header("Authorization", "Bearer " + token).exchange(),
				404, "about:blank", "Not Found");
	}

	@Test
	void frameworkRefusalsAreProblems() {
		String token = tokenWith("svc-pd-fw-" + UUID.randomUUID(), PlatformPermissions.RBAC_WRITE);
		expectProblem(client.put().uri("/v1/healthz").exchange(), 405, "about:blank", "Method Not Allowed");
		expectProblem(
				client.post().uri("/v1/rules").header("Authorization", "Bearer " + token)
						.contentType(MediaType.TEXT_PLAIN).bodyValue("not json").exchange(),
				415, "about:blank", "Unsupported Media Type");
		expectProblem(
				client.post().uri("/v1/rules").header("Authorization", "Bearer " + token)
						.contentType(MediaType.APPLICATION_JSON).bodyValue("{not json").exchange(),
				400, "about:blank", "Bad Request");
	}

	@Test
	void conflictsAndValidationUseTheirTypes() {
		String token = tokenWith("svc-pd-rule-" + UUID.randomUUID(), PlatformPermissions.RBAC_READ,
				PlatformPermissions.RBAC_WRITE);
		expectProblem(client.post().uri("/v1/rules").header("Authorization", "Bearer " + token)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(rule("rule-" + UUID.randomUUID(), 0)).exchange(),
				422, VALIDATION, "Invalid configuration");

		String key = "idem-" + UUID.randomUUID();
		String name = "rule-" + UUID.randomUUID();
		String id = client.post().uri("/v1/rules").header("Authorization", "Bearer " + token)
				.header("Idempotency-Key", key).contentType(MediaType.APPLICATION_JSON).bodyValue(rule(name, 3600))
				.exchange().expectStatus().isCreated().returnResult(Map.class).getResponseBody().blockFirst().get("id")
				.toString();
		expectProblem(
				client.post().uri("/v1/rules").header("Authorization", "Bearer " + token).header("Idempotency-Key", key)
						.contentType(MediaType.APPLICATION_JSON).bodyValue(rule(name, 60)).exchange(),
				422, IDEMPOTENCY, "Idempotency-Key reuse conflict");

		Map<String, Object> stale = new java.util.HashMap<>(rule(name, 3600));
		stale.remove("name");
		stale.put("version", 99);
		expectProblem(
				client.put().uri("/v1/rules/" + id).header("Authorization", "Bearer " + token)
						.contentType(MediaType.APPLICATION_JSON).bodyValue(stale).exchange(),
				409, "about:blank", "Conflict");
	}

	private static WebTestClient.ResponseSpec expectProblem(WebTestClient.ResponseSpec response, int status,
			String type, String title) {
		response.expectStatus().isEqualTo(status).expectHeader()
				.contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON).expectBody().jsonPath("$.type")
				.isEqualTo(type).jsonPath("$.status").isEqualTo(status).jsonPath("$.title").isEqualTo(title);
		return response;
	}

	private static Map<String, Object> rule(String name, int ttl) {
		return Map.of("name", name, "identitySelector", Map.of("identities", List.of("alice")), "nodeLabelSelector",
				Map.of("env", Map.of("op", "eq", "value", "prod")), "principals", List.of("deploy"), "ttlSeconds", ttl,
				"capabilities", List.of("shell"), "effect", "allow");
	}
}
