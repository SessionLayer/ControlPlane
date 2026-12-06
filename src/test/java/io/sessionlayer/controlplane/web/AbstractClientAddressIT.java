package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.auth.Secrets;
import io.sessionlayer.controlplane.support.AbstractAuthIT;
import io.sessionlayer.controlplane.support.StubIdp;
import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseCookie;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.EntityExchangeResult;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.reactive.function.BodyInserters;
import org.springframework.web.util.UriComponentsBuilder;

/**
 * Over a real socket, because the TCP peer is the input under test and a mock
 * exchange has none. Every request comes from 127.0.0.1; whether that peer is a
 * trusted proxy is what the two subclasses vary.
 *
 * <p>
 * The limits are tiny and their window is an hour. Not longer: the auth
 * maintenance prune (run at every context's startup, fire-and-forget, and
 * hourly) deletes any counter whose window started over an hour ago, so a
 * longer window's counter could vanish between two requests of a test.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
		"sessionlayer.mtls.server.port=0", "management.health.worm.enabled=false",
		"sessionlayer.auth.token-endpoint.max=3", "sessionlayer.auth.token-endpoint.window=PT1H",
		"sessionlayer.auth.device-poll.max=1000", "sessionlayer.auth.device-poll.window=PT1H",
		"sessionlayer.auth.code-entry.max=1000", "sessionlayer.auth.code-entry.window=PT1H"})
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

	/** A sign-in begun at the verification page, and the browser that began it. */
	record SignIn(URI authorize, String binding) {
	}

	WebTestClient.ResponseSpec submitCode(String userCode, String forwardedFor, String origin) {
		return http.post().uri("/v1/auth/verify").contentType(MediaType.APPLICATION_FORM_URLENCODED).headers(h -> {
			forwardedFor(h, forwardedFor);
			if (origin != null) {
				h.setOrigin(origin);
			}
		}).body(BodyInserters.fromFormData("user_code", userCode)).exchange();
	}

	/** Enters a user code; returns the IdP authorize URL and the binding cookie. */
	SignIn enterCode(String userCode, String forwardedFor) {
		EntityExchangeResult<Void> result = submitCode(userCode, forwardedFor, null).expectStatus()
				.isEqualTo(HttpStatus.SEE_OTHER).expectBody().isEmpty();
		ResponseCookie binding = result.getResponseCookies().getFirst("sl_device_verify");
		assertThat(binding).isNotNull();
		return new SignIn(result.getResponseHeaders().getLocation(), binding.getValue());
	}

	/** The IdP's redirect back after {@code email} signed in there. */
	WebTestClient.ResponseSpec callback(SignIn signIn, String email, String forwardedFor, boolean withBinding) {
		Map<String, String> params = query(signIn.authorize());
		String code = "code-" + UUID.randomUUID();
		IDP.registerCode(code, "sub-" + UUID.randomUUID(), email, List.of(), "sessionlayer-cp", params.get("nonce"),
				Instant.now().plusSeconds(300));
		return http.get().uri("/v1/auth/callback?code={code}&state={state}", code, params.get("state")).headers(h -> {
			forwardedFor(h, forwardedFor);
			if (withBinding) {
				h.add(HttpHeaders.COOKIE, "sl_device_verify=" + signIn.binding());
			}
		}).exchange();
	}

	/** The confirmation page of a callback that reached it. */
	String confirmationPage(SignIn signIn, String email, String forwardedFor) {
		return callback(signIn, email, forwardedFor, true).expectStatus().isOk().expectBody(String.class).returnResult()
				.getResponseBody();
	}

	WebTestClient.ResponseSpec confirm(String page, String decision, String binding, String forwardedFor) {
		return confirm(formValue(page, "login"), formValue(page, "confirm_token"), decision, binding, forwardedFor);
	}

	WebTestClient.ResponseSpec confirm(String login, String token, String decision, String binding,
			String forwardedFor) {
		MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
		form.add("login", login);
		form.add("confirm_token", token);
		form.add("decision", decision);
		return http.post().uri("/v1/auth/verify/confirm").contentType(MediaType.APPLICATION_FORM_URLENCODED)
				.headers(h -> {
					forwardedFor(h, forwardedFor);
					if (binding != null) {
						h.add(HttpHeaders.COOKIE, "sl_device_verify=" + binding);
					}
				}).body(BodyInserters.fromFormData(form)).exchange();
	}

	static String formValue(String html, String name) {
		Matcher matcher = Pattern.compile("name=\"" + name + "\" value=\"([^\"]*)\"").matcher(html);
		assertThat(matcher.find()).as("form field %s in %s", name, html).isTrue();
		return matcher.group(1);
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
