package io.sessionlayer.controlplane.recording;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import io.sessionlayer.controlplane.ControlplaneApplication;
import java.io.IOException;
import java.util.Objects;
import java.util.Properties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.diagnostics.FailureAnalyzer;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.support.SpringFactoriesLoader;
import org.springframework.mock.env.MockEnvironment;

/**
 * W-130: the recording store has no endpoint or credential default outside
 * development. Production refuses to start without an endpoint or with a
 * published credential; the dev flag supplies the development SeaweedFS.
 */
class WormStoreGuardTest {

	private static final String ENDPOINT = "https://s3.eu-west-1.amazonaws.com";

	private final ApplicationContextRunner contexts = new ApplicationContextRunner().withUserConfiguration(Bound.class);

	@Test
	void nothingShipsAnEndpointOrACredential() throws IOException {
		Properties shipped = new Properties();
		shipped.load(new ClassPathResource("application.properties").getInputStream());

		assertThat(shipped.getProperty(WormStoreGuard.ENDPOINT)).isNull();
		assertThat(shipped.getProperty(WormStoreGuard.ACCESS_KEY)).isNull();
		assertThat(shipped.getProperty(WormStoreGuard.SECRET_KEY)).isNull();
		WormProperties defaults = new WormProperties();
		assertThat(defaults.getEndpoint()).isNull();
		assertThat(defaults.getAccessKey()).isNull();
		assertThat(defaults.getSecretKey()).isNull();
	}

	@Test
	void anUnsetEndpointRefusesToStart() {
		assertThatThrownBy(() -> WormStoreGuard.check(new MockEnvironment()))
				.isInstanceOf(WormStoreNotConfiguredException.class)
				.hasMessageContaining("sessionlayer.recording.worm.endpoint is not set");
		assertThatThrownBy(() -> WormStoreGuard.check(env(" "))).isInstanceOf(WormStoreNotConfiguredException.class);
	}

	@Test
	void anEndpointWithNoCredentialStartsOnTheDefaultCredentialChain() {
		contexts.withPropertyValues(WormStoreGuard.ENDPOINT + "=" + ENDPOINT).run(context -> {
			assertThat(context).hasNotFailed();
			WormProperties worm = context.getBean(WormProperties.class);
			assertThat(worm.getEndpoint()).isEqualTo(ENDPOINT);
			assertThat(worm.getAccessKey()).isNull();
			assertThat(worm.getSecretKey()).isNull();
		});
	}

	@ParameterizedTest
	@ValueSource(strings = {"sessionlayer-dev-secret", "SESSIONLAYER-DEV-SECRET\n", "REPLACE-ME-worm-secret-key",
			"replace-me"})
	void aPublishedSecretRefusesToStart(String secret) {
		MockEnvironment environment = env(ENDPOINT).withProperty(WormStoreGuard.ACCESS_KEY, "AKIDREAL")
				.withProperty(WormStoreGuard.SECRET_KEY, secret);

		assertThatThrownBy(() -> WormStoreGuard.check(environment)).isInstanceOf(WormStoreNotConfiguredException.class)
				.hasMessageContaining("sessionlayer.recording.worm.secret-key is a credential published")
				.hasMessageNotContaining(secret.strip());
	}

	@Test
	void aPlaceholderAccessKeyRefusesToStart() {
		MockEnvironment environment = env(ENDPOINT)
				.withProperty(WormStoreGuard.ACCESS_KEY, "REPLACE-ME-worm-access-key")
				.withProperty(WormStoreGuard.SECRET_KEY, "not-a-published-secret");

		assertThatThrownBy(() -> WormStoreGuard.check(environment)).isInstanceOf(WormStoreNotConfiguredException.class)
				.hasMessageContaining("sessionlayer.recording.worm.access-key is a credential published");
	}

	@Test
	void theDevFlagSuppliesTheDevelopmentStoreWhenNothingIsSet() {
		contexts.withPropertyValues("sessionlayer.ca.local.allow-dev-kek=true").run(context -> {
			assertThat(context).hasNotFailed();
			WormProperties worm = context.getBean(WormProperties.class);
			assertThat(worm.getEndpoint()).isEqualTo("http://localhost:8333");
			assertThat(worm.getAccessKey()).isEqualTo("sessionlayer");
			assertThat(worm.getSecretKey()).isEqualTo("sessionlayer-dev-secret");
		});
	}

	@Test
	void underTheDevFlagWhatIsSetStillWins() {
		contexts.withPropertyValues("sessionlayer.ca.local.allow-dev-kek=true",
				WormStoreGuard.ENDPOINT + "=http://seaweedfs:8333", WormStoreGuard.ACCESS_KEY + "=").run(context -> {
					WormProperties worm = context.getBean(WormProperties.class);
					assertThat(worm.getEndpoint()).isEqualTo("http://seaweedfs:8333");
					assertThat(worm.getAccessKey()).isEmpty();
				});
	}

	@Test
	void anExplicitlyFalseDevFlagStillRefuses() {
		contexts.withPropertyValues("sessionlayer.ca.local.allow-dev-kek=false").run(context -> assertThat(context)
				.hasFailed().getFailure().isInstanceOf(WormStoreNotConfiguredException.class));
	}

	/**
	 * The database-password refusal guards the audit trail and runs first; with
	 * real passwords and no store endpoint, the application refuses on the store
	 * before any bean - before Flyway, R2DBC or the S3 client.
	 */
	@Test
	void theApplicationRefusesBeforeTouchingAnything() {
		Throwable failure = catchThrowable(() -> new SpringApplicationBuilder(ControlplaneApplication.class).run(
				"--spring.r2dbc.url=r2dbc:postgresql://127.0.0.1:1/nowhere", "--spring.r2dbc.password=Zq8vT1mKp4Lr7Wx2",
				"--spring.flyway.url=jdbc:postgresql://127.0.0.1:1/nowhere",
				"--spring.flyway.password=Hn3sY6cQ9wE2rT5u",
				"--spring.flyway.placeholders.cpRuntimePassword=Zq8vT1mKp4Lr7Wx2", "--server.port=0",
				"--sessionlayer.mtls.server.enabled=false", "--sessionlayer.coldstart.enabled=false"));

		assertThat(failure).isNotNull();
		Throwable cause = failure;
		while (cause != null && !(cause instanceof WormStoreNotConfiguredException)) {
			cause = cause.getCause();
		}
		assertThat(cause).as("the store refusal, not a connection error: %s", failure)
				.isInstanceOf(WormStoreNotConfiguredException.class);
	}

	@Test
	void anOperatorIsToldWhichVariablesToSet() throws IOException {
		String registrations = new ClassPathResource("META-INF/spring.factories").getContentAsString(UTF_8);
		assertThat(registrations).contains(WormStoreNotConfiguredFailureAnalyzer.class.getName());
		FailureAnalyzer analyzer = SpringFactoriesLoader.forDefaultResourceLocation()
				.load(FailureAnalyzer.class, SpringFactoriesLoader.ArgumentResolver.none(), (type, impl, failure) -> {
				}).stream().filter(Objects::nonNull).filter(a -> a instanceof WormStoreNotConfiguredFailureAnalyzer)
				.findFirst().orElseThrow();

		FailureAnalysis analysis = analyzer.analyze(new IllegalStateException("context refresh failed",
				new WormStoreNotConfiguredException("refusing to start: sessionlayer.recording.worm.endpoint ...")));

		assertThat(analysis).isNotNull();
		assertThat(analysis.getAction()).contains("SESSIONLAYER_RECORDING_WORM_ENDPOINT")
				.contains("SESSIONLAYER_RECORDING_WORM_ACCESS_KEY").contains("SESSIONLAYER_RECORDING_WORM_SECRET_KEY")
				.contains("recording.worm.endpoint").contains("SESSIONLAYER_CA_LOCAL_ALLOW_DEV_KEK");
	}

	@Test
	void aRealCredentialStarts() {
		MockEnvironment environment = env(ENDPOINT).withProperty(WormStoreGuard.ACCESS_KEY, "AKIDREAL")
				.withProperty(WormStoreGuard.SECRET_KEY, "not-a-published-secret");

		assertThatCode(() -> WormStoreGuard.check(environment)).doesNotThrowAnyException();
	}

	private static MockEnvironment env(String endpoint) {
		return new MockEnvironment().withProperty(WormStoreGuard.ENDPOINT, endpoint);
	}

	@Configuration(proxyBeanMethods = false)
	@EnableConfigurationProperties(WormProperties.class)
	@Import(WormStoreGuard.class)
	static class Bound {
	}
}
