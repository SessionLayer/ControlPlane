package io.sessionlayer.controlplane.web;

import io.sessionlayer.controlplane.auth.Secrets;
import io.sessionlayer.controlplane.support.AbstractAuthIT;
import io.sessionlayer.controlplane.support.StubIdp;
import java.net.URI;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Over a real socket, because the TCP peer is the input under test and a mock
 * exchange has none. Every request comes from 127.0.0.1; whether that peer is a
 * trusted proxy is what the two subclasses vary.
 *
 * <p>
 * The limits are tiny and their window is ten years, so a count is never reset
 * by a window boundary in the middle of a test.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
		"sessionlayer.mtls.server.port=0", "management.health.worm.enabled=false",
		"sessionlayer.auth.token-endpoint.max=3", "sessionlayer.auth.token-endpoint.window=P3650D",
		"sessionlayer.auth.device-poll.max=1000", "sessionlayer.auth.device-poll.window=P3650D"})
abstract class AbstractClientAddressIT extends AbstractAuthIT {

	static final String USER = "installer";
	static final String PASSWORD = "install-time-secret";

	static final StubIdp IDP;
	static {
		try {
			IDP = new StubIdp("sessionlayer-cp");
		} catch (Exception e) {
			throw new ExceptionInInitializerError(e);
		}
	}

	@DynamicPropertySource
	static void common(DynamicPropertyRegistry registry) {
		registry.add("sessionlayer.oidc.enabled", () -> "true");
		registry.add("sessionlayer.oidc.issuer", IDP::issuer);
		registry.add("sessionlayer.oidc.client-id", () -> "sessionlayer-cp");
		registry.add("sessionlayer.oidc.redirect-uri", () -> "http://cp.example/v1/auth/callback");
		registry.add("sessionlayer.rest-security.basic-auth.enabled", () -> "true");
		registry.add("sessionlayer.rest-security.basic-auth.username", () -> USER);
		registry.add("sessionlayer.rest-security.basic-auth.password-hash",
				() -> new BCryptPasswordEncoder(4).encode(PASSWORD));
		registry.add("sessionlayer.rest-security.basic-auth.allowed-cidrs", () -> "198.51.100.0/24");
	}

	@Autowired
	DatabaseClient db;

	@Value("${local.server.port}")
	int port;

	WebTestClient http;

	@BeforeEach
	void freshBucketsAndClient() {
		db.sql("DELETE FROM runtime.auth_rate_limit WHERE bucket LIKE 'token:%' OR bucket LIKE 'verify:%'").fetch()
				.rowsUpdated().block();
		http = WebTestClient.bindToServer().baseUrl("http://127.0.0.1:" + port).build();
	}

	/** An unknown client: always 401 (or 429 once its bucket is spent). */
	WebTestClient.ResponseSpec token(String forwardedFor) {
		return http.post().uri("/v1/oauth2/token").contentType(MediaType.APPLICATION_FORM_URLENCODED)
				.headers(h -> forwardedFor(h, forwardedFor))
				.body(BodyInserters.fromFormData("grant_type", "client_credentials")
						.with("client_id", "nobody-" + System.nanoTime()).with("client_secret", "wrong"))
				.exchange();
	}

	/**
	 * A Basic-authenticated subject holds no grant, so it gets 403; anyone else
	 * 401.
	 */
	WebTestClient.ResponseSpec basic(String forwardedFor) {
		return http.get().uri("/v1/pins?identity=nobody").headers(h -> {
			h.setBasicAuth(USER, PASSWORD);
			forwardedFor(h, forwardedFor);
		}).exchange();
	}

	Long bucketCount(String bucket) {
		return db.sql("SELECT count FROM runtime.auth_rate_limit WHERE bucket = :bucket").bind("bucket", bucket)
				.map(row -> row.get(0, Integer.class).longValue()).one().block();
	}

	Optional<String> latestAuditSourceIp(String action, String outcome) {
		return db
				.sql("SELECT source_ip FROM runtime.audit_event WHERE action = :action AND outcome = :outcome"
						+ " ORDER BY seq DESC LIMIT 1")
				.bind("action", action).bind("outcome", outcome)
				.map(row -> Optional.ofNullable(row.get(0, String.class))).one().block();
	}

	/** Starts a sign-in at the verification page; returns the IdP authorize URL. */
	URI beginSignIn(String path, String forwardedFor) {
		return http.get().uri(path).headers(h -> forwardedFor(h, forwardedFor)).exchange().expectStatus().isFound()
				.returnResult(Void.class).getResponseHeaders().getLocation();
	}

	/**
	 * The browser address stored with the sign-in that authorize URL belongs to.
	 */
	String signInSourceIp(URI authorizeUrl) {
		return db.sql("SELECT source_ip FROM runtime.oidc_login WHERE state_hash = :hash")
				.bind("hash", Secrets.sha256Hex(query(authorizeUrl).get("state")))
				.map(row -> Optional.ofNullable(row.get(0, String.class))).one().block().orElse(null);
	}

	static Map<String, String> query(URI location) {
		return UriComponentsBuilder.fromUri(location).build().getQueryParams().toSingleValueMap();
	}

	static void forwardedFor(HttpHeaders headers, String value) {
		if (value != null) {
			headers.add("X-Forwarded-For", value);
		}
	}
}
