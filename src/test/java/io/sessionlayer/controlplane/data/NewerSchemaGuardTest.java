package io.sessionlayer.controlplane.data;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.config.ComponentDescriptor;
import java.io.IOException;
import java.util.Objects;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.CoreErrorCode;
import org.flywaydb.core.api.ErrorDetails;
import org.flywaydb.core.api.MigrationInfo;
import org.flywaydb.core.api.MigrationInfoService;
import org.flywaydb.core.api.MigrationState;
import org.flywaydb.core.api.MigrationVersion;
import org.flywaydb.core.api.exception.FlywayValidateException;
import org.junit.jupiter.api.Test;
import org.springframework.boot.ExitCodeGenerator;
import org.springframework.boot.diagnostics.FailureAnalysis;
import org.springframework.boot.diagnostics.FailureAnalyzer;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.support.SpringFactoriesLoader;

/**
 * W-105 (NFR-7): which schema histories {@link NewerSchemaGuard} refuses, that
 * it refuses before Flyway migrates, and how the refusal reads.
 * {@link NewerSchemaRefusalIT} runs it against Postgres.
 */
class NewerSchemaGuardTest {

	private static final String RELEASE = "1.0.0-rc.3";

	private final NewerSchemaGuard guard = new NewerSchemaGuard(new ComponentDescriptor(RELEASE));

	private final Flyway flyway = mock(Flyway.class);

	@Test
	void aMigrationNewerThanEveryShippedOneIsRefusedBeforeFlywayMigrates() {
		MigrationInfo newer = migration("3", MigrationState.FUTURE_SUCCESS);
		MigrationInfoService history = history(applied("1"), applied("2"), newer);
		when(flyway.info()).thenReturn(history);

		Throwable refused = catchThrowable(() -> guard.migrate(flyway));

		assertThat(refused).isInstanceOf(NewerSchemaException.class).hasNoCause();
		String versions = "refusing to start: the database schema is at version 3, newer than version 2,";
		assertThat(refused).hasMessageStartingWith(versions);
		assertThat(refused).hasMessageContaining("the latest migration this Control Plane (1.0.0-rc.3) ships.");
		assertThat(refused).hasMessageContaining("This Control Plane is older than the database");
		assertThat(refused).hasMessageContaining("restore the backup taken before the upgrade");
		assertThat(refused).hasMessageContaining("docs/operations/upgrades.md#rollback");
		verify(flyway, never()).migrate();
	}

	/** A newer release's migration that failed half-way is still newer. */
	@Test
	void aFailedNewerMigrationIsRefusedToo() {
		MigrationInfoService history = history(applied("1"), migration("2", MigrationState.FUTURE_FAILED));
		when(flyway.info()).thenReturn(history);

		Throwable refused = catchThrowable(() -> guard.migrate(flyway));

		assertThat(refused).isInstanceOf(NewerSchemaException.class);
		assertThat(refused).hasMessageContaining("at version 2, newer than version 1,");
		verify(flyway, never()).migrate();
	}

	/** Versions compare as numbers, part by part, as Flyway orders them. */
	@Test
	void theNewestVersionOnEachSideIsNamed() {
		MigrationInfo pending = migration("9.1", MigrationState.PENDING);
		MigrationInfo newest = migration("10", MigrationState.FUTURE_SUCCESS);
		MigrationInfo newer = migration("9.2", MigrationState.FUTURE_SUCCESS);
		MigrationInfoService history = history(applied("9"), pending, newest, newer);
		when(flyway.info()).thenReturn(history);

		Throwable refused = catchThrowable(() -> guard.migrate(flyway));

		assertThat(refused).isInstanceOf(NewerSchemaException.class);
		assertThat(refused).hasMessageContaining("at version 10, newer than version 9.1,");
	}

	@Test
	void aCurrentOrOlderDatabaseIsMigrated() {
		MigrationInfo repeatable = migration(null, MigrationState.MISSING_SUCCESS);
		MigrationInfoService history = history(applied("1"), migration("2", MigrationState.PENDING), repeatable);
		when(flyway.info()).thenReturn(history);

		guard.migrate(flyway);

		verify(flyway).migrate();
	}

	/**
	 * A newer release migrated the database between the check and Flyway's own
	 * validation, which no longer ignores that migration: the same refusal, with
	 * Flyway's failure as its cause.
	 */
	@Test
	void aNewerReleaseMigratingAfterTheCheckIsTheSameRefusal() {
		FlywayValidateException validation = validationFailure();
		MigrationInfo newer = migration("3", MigrationState.FUTURE_SUCCESS);
		MigrationInfoService before = history(applied("1"), applied("2"));
		MigrationInfoService after = history(applied("1"), applied("2"), newer);
		when(flyway.info()).thenReturn(before, after);
		when(flyway.migrate()).thenThrow(validation);

		Throwable refused = catchThrowable(() -> guard.migrate(flyway));

		assertThat(refused).isInstanceOf(NewerSchemaException.class).hasCause(validation);
		assertThat(refused).hasMessageContaining("at version 3, newer than version 2,");
	}

	@Test
	void anyOtherValidationFailureIsFlywaysOwn() {
		FlywayValidateException validation = validationFailure();
		MigrationInfoService history = history(applied("1"), applied("2"));
		when(flyway.info()).thenReturn(history);
		when(flyway.migrate()).thenThrow(validation);

		assertThat(catchThrowable(() -> guard.migrate(flyway))).isSameAs(validation);
	}

	/** Spring Boot ends the process with this status once it has reported it. */
	@Test
	void theRefusalCarriesAFailureExitStatus() {
		ExitCodeGenerator refusal = new NewerSchemaException("3", "2", RELEASE, null);

		assertThat(refusal.getExitCode()).isEqualTo(1);
	}

	@Test
	void anOperatorIsToldHowToGetBack() throws IOException {
		String registrations = new ClassPathResource("META-INF/spring.factories").getContentAsString(UTF_8);
		assertThat(registrations).contains(NewerSchemaFailureAnalyzer.class.getName());
		FailureAnalyzer analyzer = SpringFactoriesLoader.forDefaultResourceLocation()
				.load(FailureAnalyzer.class, SpringFactoriesLoader.ArgumentResolver.none(), (type, impl, failure) -> {
				}).stream().filter(Objects::nonNull).filter(a -> a instanceof NewerSchemaFailureAnalyzer).findFirst()
				.orElseThrow();
		NewerSchemaException refusal = new NewerSchemaException("3", "2", RELEASE, null);

		FailureAnalysis analysis = analyzer.analyze(new IllegalStateException("context refresh failed", refusal));

		assertThat(analysis).isNotNull();
		assertThat(analysis.getDescription()).isEqualTo(refusal.getMessage());
		String action = analysis.getAction();
		assertThat(action).contains("Start the release that migrated the database, or a newer one");
		assertThat(action).contains("restore the database from the backup taken before the upgrade");
		assertThat(action).contains("docs/operations/upgrades.md#rollback");
		assertThat(action).contains("This Control Plane has not changed the database.");
	}

	private static FlywayValidateException validationFailure() {
		String message = "Detected applied migration not resolved locally: 3.";
		ErrorDetails details = new ErrorDetails(CoreErrorCode.APPLIED_VERSIONED_MIGRATION_NOT_RESOLVED, message);
		return new FlywayValidateException(details, message);
	}

	private static MigrationInfoService history(MigrationInfo... migrations) {
		MigrationInfoService history = mock(MigrationInfoService.class);
		when(history.all()).thenReturn(migrations);
		return history;
	}

	private static MigrationInfo applied(String version) {
		return migration(version, MigrationState.SUCCESS);
	}

	private static MigrationInfo migration(String version, MigrationState state) {
		MigrationInfo migration = mock(MigrationInfo.class);
		when(migration.getVersion()).thenReturn(version == null ? null : MigrationVersion.fromVersion(version));
		when(migration.getState()).thenReturn(state);
		return migration;
	}
}
