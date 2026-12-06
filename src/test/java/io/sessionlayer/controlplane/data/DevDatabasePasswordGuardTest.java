package io.sessionlayer.controlplane.data;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import io.sessionlayer.controlplane.ControlplaneApplication;
import java.io.IOException;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import org.junit.jupiter.api.Test;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.diagnostics.FailureAnalyzer;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.support.SpringFactoriesLoader;
import org.springframework.mock.env.MockEnvironment;

class DevDatabasePasswordGuardTest {

	private static final String REAL = "Zq8vT1mKp4Lr7Wx2";

	/** The constant the guard compares with is the value this jar ships. */
	@Test
	void theGuardedValueIsTheShippedDefault() throws IOException {
		Properties shipped = new Properties();
		shipped.load(new ClassPathResource("application.properties").getInputStream());

		assertThat(shipped.getProperty("spring.r2dbc.password")).isEqualTo(DevDatabasePasswordGuard.DEV_PASSWORD);
		assertThat(shipped.getProperty("spring.flyway.placeholders.cpRuntimePassword"))
				.isEqualTo(DevDatabasePasswordGuard.DEV_PASSWORD);
	}

	@Test
	void theShippedDefaultsAreRefused() {
		assertThatThrownBy(() -> DevDatabasePasswordGuard.check(env("cp_runtime", "cp_runtime")))
				.isInstanceOf(InsecureDatabasePasswordException.class)
				.hasMessageContaining("spring.flyway.placeholders.cpRuntimePassword and spring.r2dbc.password are");
	}

	@Test
	void eitherOneAtTheDevelopmentValueIsRefused() {
		assertThatThrownBy(() -> DevDatabasePasswordGuard.check(env(REAL, "cp_runtime")))
				.isInstanceOf(InsecureDatabasePasswordException.class).hasMessageContaining("spring.r2dbc.password is")
				.hasMessageNotContaining("placeholders");
		assertThatThrownBy(() -> DevDatabasePasswordGuard.check(env("cp_runtime", REAL)))
				.isInstanceOf(InsecureDatabasePasswordException.class)
				.hasMessageContaining("spring.flyway.placeholders.cpRuntimePassword is");
	}

	@Test
	void realPasswordsStart() {
		assertThatCode(() -> DevDatabasePasswordGuard.check(env(REAL, REAL))).doesNotThrowAnyException();
	}

	@Test
	void theDevFlagAcceptsTheDevelopmentValueDeliberately() {
		MockEnvironment environment = env("cp_runtime", "cp_runtime")
				.withProperty("sessionlayer.ca.local.allow-dev-kek", "true");

		assertThatCode(() -> DevDatabasePasswordGuard.check(environment)).doesNotThrowAnyException();
	}

	@Test
	void anExplicitlyFalseDevFlagStillRefuses() {
		MockEnvironment environment = env("cp_runtime", REAL).withProperty("sessionlayer.ca.local.allow-dev-kek",
				"false");

		assertThatThrownBy(() -> DevDatabasePasswordGuard.check(environment))
				.isInstanceOf(InsecureDatabasePasswordException.class);
	}

	/**
	 * With Flyway off nothing applies the placeholder, so only the login counts.
	 */
	@Test
	void thePlaceholderIsIgnoredWhenFlywayIsOff() {
		MockEnvironment environment = env("cp_runtime", REAL).withProperty("spring.flyway.enabled", "false");

		assertThatCode(() -> DevDatabasePasswordGuard.check(environment)).doesNotThrowAnyException();
	}

	/**
	 * How the Helm chart and the systemd unit supply it. The variable name
	 * lower-cases the map key; the guard must still see it.
	 */
	@Test
	void thePlaceholderSetThroughTheEnvironmentIsSeen() {
		StandardEnvironment environment = new StandardEnvironment();
		// Boot maps variable names to property names only for the source under this
		// name.
		environment.getPropertySources().replace(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
				new SystemEnvironmentPropertySource(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME, Map.of(
						"SPRING_FLYWAY_PLACEHOLDERS_CPRUNTIMEPASSWORD", "cp_runtime", "SPRING_R2DBC_PASSWORD", REAL)));

		assertThatThrownBy(() -> DevDatabasePasswordGuard.check(environment))
				.isInstanceOf(InsecureDatabasePasswordException.class).hasMessageContaining("placeholders");
	}

	/**
	 * The refusal comes before any bean, Flyway's migration included: the
	 * placeholder is applied on the first migration only, so refusing after it
	 * would leave the role with the published password. Both databases here are
	 * unreachable, so if Flyway or R2DBC ran first the failure would be a
	 * connection error instead.
	 */
	@Test
	void theApplicationRefusesBeforeTouchingTheDatabase() {
		Throwable failure = catchThrowable(() -> new SpringApplicationBuilder(ControlplaneApplication.class).run(
				"--spring.r2dbc.url=r2dbc:postgresql://127.0.0.1:1/nowhere",
				"--spring.flyway.url=jdbc:postgresql://127.0.0.1:1/nowhere", "--server.port=0",
				"--sessionlayer.mtls.server.enabled=false", "--sessionlayer.coldstart.enabled=false"));

		assertThat(failure).isNotNull();
		Throwable cause = failure;
		while (cause != null && !(cause instanceof InsecureDatabasePasswordException)) {
			cause = cause.getCause();
		}
		assertThat(cause).as("the refusal, not a connection error: %s", failure)
				.isInstanceOf(InsecureDatabasePasswordException.class);
	}

	@Test
	void anOperatorIsToldWhichVariablesToSet() throws IOException {
		String registrations = new ClassPathResource("META-INF/spring.factories").getContentAsString(UTF_8);
		assertThat(registrations).contains(InsecureDatabasePasswordFailureAnalyzer.class.getName());
		FailureAnalyzer analyzer = SpringFactoriesLoader.forDefaultResourceLocation()
				.load(FailureAnalyzer.class, SpringFactoriesLoader.ArgumentResolver.none(), (type, impl, failure) -> {
				}).stream().filter(Objects::nonNull).filter(a -> a instanceof InsecureDatabasePasswordFailureAnalyzer)
				.findFirst().orElseThrow();

		FailureAnalysis analysis = analyzer.analyze(new IllegalStateException("context refresh failed",
				new InsecureDatabasePasswordException("refusing to start: spring.r2dbc.password is ...")));

		assertThat(analysis).isNotNull();
		assertThat(analysis.getAction()).contains("SPRING_FLYWAY_PLACEHOLDERS_CPRUNTIMEPASSWORD")
				.contains("SPRING_R2DBC_PASSWORD").contains("secrets.existingSecret")
				.contains("SESSIONLAYER_CA_LOCAL_ALLOW_DEV_KEK").contains("ALTER ROLE cp_runtime");
	}

	private static MockEnvironment env(String placeholder, String r2dbcPassword) {
		return new MockEnvironment().withProperty("spring.flyway.placeholders.cpRuntimePassword", placeholder)
				.withProperty("spring.r2dbc.password", r2dbcPassword);
	}
}
