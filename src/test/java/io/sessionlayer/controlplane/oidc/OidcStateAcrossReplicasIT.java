package io.sessionlayer.controlplane.oidc;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.ControlplaneApplication;
import io.sessionlayer.controlplane.support.AbstractAuthIT;
import io.sessionlayer.controlplane.support.StubIdp;
import io.sessionlayer.controlplane.support.TestConnectionBudget;
import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.util.UriComponentsBuilder;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * Two Control Plane processes on one database and one KEK, as the chart's
 * {@code replicaCount: 2} runs them, with no {@code state-hmac-key} set. The
 * IdP's redirect lands on either; whichever it lands on must re-derive the
 * nonce and the PKCE verifier of a sign-in the other began. The stub IdP
 * enforces PKCE, so a wrong verifier fails the code exchange and a wrong nonce
 * fails the ID token.
 */
class OidcStateAcrossReplicasIT extends AbstractAuthIT {

	private static final String CLIENT_ID = "sessionlayer-cp";
	private static final String REDIRECT_URI = "http://cp.example/v1/auth/callback";
	private static final StubIdp IDP;
	static {
		try {
			IDP = new StubIdp(CLIENT_ID);
		} catch (Exception e) {
			throw new ExceptionInInitializerError(e);
		}
	}

	private static ConfigurableApplicationContext replicaB;

	@DynamicPropertySource
	static void oidc(DynamicPropertyRegistry registry) {
		registry.add("sessionlayer.oidc.enabled", () -> "true");
		registry.add("sessionlayer.oidc.issuer", IDP::issuer);
		registry.add("sessionlayer.oidc.client-id", () -> CLIENT_ID);
		registry.add("sessionlayer.oidc.redirect-uri", () -> REDIRECT_URI);
	}

	@Autowired
	OidcRpService replicaA;

	/** Command-line arguments, so they outrank application.properties. */
	@BeforeAll
	static void startReplicaB() {
		replicaB = new SpringApplicationBuilder(ControlplaneApplication.class).run(
				"--spring.r2dbc.url=" + String.format("r2dbc:postgresql://%s:%d/%s", POSTGRES.getHost(),
						POSTGRES.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT), POSTGRES.getDatabaseName()),
				"--spring.r2dbc.username=cp_runtime", "--spring.r2dbc.password=cp_runtime",
				"--spring.r2dbc.pool.max-size=" + TestConnectionBudget.POOL_MAX_SIZE,
				"--spring.flyway.url=" + POSTGRES.getJdbcUrl(), "--spring.flyway.user=" + POSTGRES.getUsername(),
				"--spring.flyway.password=" + POSTGRES.getPassword(),
				"--spring.flyway.placeholders.cpRuntimePassword=cp_runtime", "--sessionlayer.coldstart.enabled=false",
				"--sessionlayer.mtls.server.enabled=false", "--sessionlayer.ca.local.allow-dev-kek=true",
				"--server.port=0", "--management.health.worm.enabled=false", "--sessionlayer.oidc.enabled=true",
				"--sessionlayer.oidc.issuer=" + IDP.issuer(), "--sessionlayer.oidc.client-id=" + CLIENT_ID,
				"--sessionlayer.oidc.redirect-uri=" + REDIRECT_URI);
	}

	@AfterAll
	static void stopReplicaB() {
		if (replicaB != null) {
			replicaB.close();
		}
	}

	@Test
	void aSignInBegunOnOneReplicaCompletesOnTheOther() {
		assertThat(completeOn(replicaB.getBean(OidcRpService.class), beginOn(replicaA), "erin@corp.example"))
				.isEqualTo("erin@corp.example");
		assertThat(completeOn(replicaA, beginOn(replicaB.getBean(OidcRpService.class)), "finn@corp.example"))
				.isEqualTo("finn@corp.example");
	}

	private static Map<String, String> beginOn(OidcRpService replica) {
		String authorizeUrl = replica.beginLogin("web_login", null, "203.0.113.5").block();
		return UriComponentsBuilder.fromUri(URI.create(authorizeUrl)).build().getQueryParams().toSingleValueMap();
	}

	private static String completeOn(OidcRpService replica, Map<String, String> authorize, String email) {
		String code = "code-" + UUID.randomUUID();
		IDP.registerCode(code, "sub-" + UUID.randomUUID(), email, List.of(), CLIENT_ID, authorize.get("nonce"),
				Instant.now().plusSeconds(300));
		IDP.requirePkce(code, authorize.get("code_challenge"));
		return replica.handleCallback(code, authorize.get("state"), "203.0.113.5").block().identity();
	}
}
