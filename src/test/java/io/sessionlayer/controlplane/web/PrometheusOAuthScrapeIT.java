package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.authz.Identities;
import io.sessionlayer.controlplane.data.config.PlatformRole;
import io.sessionlayer.controlplane.data.config.PlatformRoleRepository;
import io.sessionlayer.controlplane.data.config.RoleBinding;
import io.sessionlayer.controlplane.data.config.RoleBindingRepository;
import io.sessionlayer.controlplane.data.config.ServiceAccount;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.machine.MachineIdentityService;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.AbstractAuthIT;
import io.sessionlayer.controlplane.support.TestImages;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.annotation.DirtiesContext;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The scrape recipe the metrics reference gives operators, run as written: a
 * real Prometheus authenticates with its native {@code oauth2} block (the Go
 * client-credentials client) against {@code /v1/oauth2/token}, then scrapes
 * {@code /actuator/prometheus} with the token it got.
 */
// Its own server context, closed after the class so that it does not hold a
// connection pool against the shared Postgres for the rest of the suite.
@DirtiesContext
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
		"sessionlayer.mtls.server.port=0", "sessionlayer.auth.token-endpoint.max=1000000"})
class PrometheusOAuthScrapeIT extends AbstractAuthIT {

	@Value("${local.server.port}")
	int port;

	@Autowired
	ServiceAccountRepository serviceAccounts;
	@Autowired
	PlatformRoleRepository roles;
	@Autowired
	RoleBindingRepository bindings;
	@Autowired
	MachineIdentityService machineIdentity;

	@Test
	void prometheusScrapesTheMetricsEndpointWithItsOAuthClient() throws Exception {
		String name = "prometheus-scraper-" + UUID.randomUUID();
		ServiceAccount sa = serviceAccounts.save(ServiceAccount.create(name, "scraper", "client_secret", null, "api"))
				.block();
		String secret = machineIdentity.issueCredential(sa.id(), "client_secret", null, null, false, "admin").block()
				.clientSecret();
		PlatformRole role = roles.save(PlatformRole.create("metrics-" + UUID.randomUUID(),
				List.of(PlatformPermissions.METRICS_READ), "scrape", "default")).block();
		bindings.save(RoleBinding.create(role.id(), "user", Identities.serviceAccount(name), null, "default")).block();

		String host = "host.docker.internal:" + port;
		String config = """
				global:
				  scrape_interval: 2s
				scrape_configs:
				  - job_name: sessionlayer-controlplane
				    metrics_path: /actuator/prometheus
				    scheme: http
				    static_configs:
				      - targets: ["%s"]
				    oauth2:
				      client_id: %s
				      client_secret_file: /etc/prometheus/sessionlayer-client-secret
				      token_url: http://%s/v1/oauth2/token
				""".formatted(host, name, host);

		try (GenericContainer<?> prometheus = new GenericContainer<>(DockerImageName.parse(TestImages.PROMETHEUS))
				.withExtraHost("host.docker.internal", "host-gateway")
				.withCopyToContainer(Transferable.of(config), "/etc/prometheus/prometheus.yml")
				.withCopyToContainer(Transferable.of(secret), "/etc/prometheus/sessionlayer-client-secret")
				.withExposedPorts(9090).waitingFor(Wait.forHttp("/-/ready").forPort(9090).forStatusCode(200))) {
			prometheus.start();
			URI targets = URI.create("http://" + prometheus.getHost() + ":" + prometheus.getMappedPort(9090)
					+ "/api/v1/targets?state=active");

			JsonNode target = awaitScraped(targets, Duration.ofSeconds(60));
			assertThat(target.get("lastError").stringValue()).isEmpty();
			assertThat(target.get("health").stringValue()).isEqualTo("up");
		}
	}

	private static JsonNode awaitScraped(URI targets, Duration timeout) throws Exception {
		HttpClient http = HttpClient.newHttpClient();
		JsonMapper json = JsonMapper.builder().build();
		Instant deadline = Instant.now().plus(timeout);
		JsonNode last = null;
		while (Instant.now().isBefore(deadline)) {
			String body = http.send(HttpRequest.newBuilder(targets).build(), HttpResponse.BodyHandlers.ofString())
					.body();
			JsonNode active = json.readTree(body).path("data").path("activeTargets");
			if (active.size() == 1) {
				last = active.get(0);
				if ("up".equals(last.path("health").stringValue())) {
					return last;
				}
			}
			Thread.sleep(500);
		}
		throw new AssertionError("Prometheus never scraped the Control Plane; last target state: " + last);
	}
}
