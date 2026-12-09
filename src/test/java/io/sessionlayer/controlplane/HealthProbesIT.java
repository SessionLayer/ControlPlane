package io.sessionlayer.controlplane;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.mtls.GrpcMtlsServer;
import io.sessionlayer.controlplane.support.TestImages;
import java.time.Duration;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.health.actuate.endpoint.HealthEndpointGroups;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpStatus;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * Readiness follows the replica's own ability to serve - the database and the
 * mTLS gRPC listener - while liveness never follows a shared dependency. The
 * database outage is real: this class owns its Postgres container and stops it,
 * so the context is discarded afterwards.
 */
@Testcontainers
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
		"sessionlayer.mtls.server.port=0", "management.health.worm.enabled=false",
		"spring.r2dbc.pool.max-acquire-time=2s"})
class HealthProbesIT {

	private static final Duration PROBE_WAIT = Duration.ofSeconds(30);

	@Container
	static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(TestImages.postgres())
			.withDatabaseName("sessionlayer").withUsername("sessionlayer").withPassword("sessionlayer");

	@DynamicPropertySource
	static void dataSources(DynamicPropertyRegistry registry) {
		registry.add("spring.r2dbc.url", () -> String.format("r2dbc:postgresql://%s:%d/%s", POSTGRES.getHost(),
				POSTGRES.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT), POSTGRES.getDatabaseName()));
		registry.add("spring.r2dbc.username", () -> "cp_runtime");
		registry.add("spring.r2dbc.password", () -> "cp_runtime");
		registry.add("spring.flyway.url", POSTGRES::getJdbcUrl);
		registry.add("spring.flyway.user", POSTGRES::getUsername);
		registry.add("spring.flyway.password", POSTGRES::getPassword);
		registry.add("spring.flyway.placeholders.cpRuntimePassword", () -> "cp_runtime");
		registry.add("sessionlayer.ca.local.allow-dev-kek", () -> "true");
	}

	@Autowired
	private HealthEndpointGroups groups;
	@Autowired
	private GrpcMtlsServer grpcServer;

	@Value("${local.server.port}")
	private int port;

	private WebTestClient web;

	@BeforeEach
	void bindClient() {
		web = WebTestClient.bindToServer().baseUrl("http://localhost:" + port).responseTimeout(Duration.ofSeconds(10))
				.build();
	}

	@Test
	@Order(1)
	void readinessHasTheDatabaseAndTheGrpcListenerAndLivenessHasNeither() {
		assertThat(groups.get("readiness").isMember("readinessState")).isTrue();
		assertThat(groups.get("readiness").isMember("r2dbc")).isTrue();
		assertThat(groups.get("readiness").isMember("grpcMtls")).isTrue();
		assertThat(groups.get("liveness").isMember("livenessState")).isTrue();
		assertThat(groups.get("liveness").isMember("r2dbc")).isFalse();
		assertThat(groups.get("liveness").isMember("grpcMtls")).isFalse();

		assertThat(status("/actuator/health/readiness")).isEqualTo(HttpStatus.OK);
		assertThat(status("/actuator/health/liveness")).isEqualTo(HttpStatus.OK);
	}

	@Test
	@Order(2)
	void aGrpcListenerThatIsNotServingTakesTheReplicaOutOfReadinessOnly() {
		grpcServer.stop();
		try {
			assertThat(status("/actuator/health/readiness")).isEqualTo(HttpStatus.SERVICE_UNAVAILABLE);
			assertThat(status("/actuator/health/liveness")).isEqualTo(HttpStatus.OK);
		} finally {
			grpcServer.start();
		}
		assertThat(status("/actuator/health/readiness")).isEqualTo(HttpStatus.OK);
	}

	@Test
	@Order(3)
	void aStoppedDatabaseTakesTheReplicaOutOfReadinessOnly() {
		assertThat(status("/actuator/health/readiness")).isEqualTo(HttpStatus.OK);

		POSTGRES.stop();

		awaitStatus("/actuator/health/readiness", HttpStatus.SERVICE_UNAVAILABLE);
		assertThat(status("/actuator/health/liveness")).isEqualTo(HttpStatus.OK);
	}

	private HttpStatus status(String path) {
		return HttpStatus.valueOf(web.get().uri(path).exchange().returnResult(String.class).getStatus().value());
	}

	private void awaitStatus(String path, HttpStatus expected) {
		long deadline = System.nanoTime() + PROBE_WAIT.toNanos();
		HttpStatus last = status(path);
		while (last != expected && System.nanoTime() < deadline) {
			try {
				Thread.sleep(250);
			} catch (InterruptedException e) {
				Thread.currentThread().interrupt();
				break;
			}
			last = status(path);
		}
		assertThat(last).as("%s within %s", path, PROBE_WAIT).isEqualTo(expected);
	}
}
