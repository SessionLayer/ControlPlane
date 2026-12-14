package io.sessionlayer.controlplane.data;

import org.springframework.boot.ExitCodeGenerator;

/**
 * Its own type so {@link NewerSchemaFailureAnalyzer} can box it. An
 * {@link ExitCodeGenerator} so Spring Boot's main-thread handler ends the
 * process once the failure is reported, whatever non-daemon thread the context
 * started before Flyway ran.
 */
public class NewerSchemaException extends IllegalStateException implements ExitCodeGenerator {

	private static final long serialVersionUID = 1L;

	private static final String MESSAGE = """
			refusing to start: the database schema is at version %s, newer than version %s, the \
			latest migration this Control Plane (%s) ships. This Control Plane is older than the \
			database: a newer release has migrated it. Run that release or a newer one, or restore \
			the backup taken before the upgrade and start this release on it; see Rollback in the \
			Upgrades guide (docs/operations/upgrades.md#rollback).""";

	NewerSchemaException(String databaseVersion, String latestVersion, String release, Throwable cause) {
		super(MESSAGE.formatted(databaseVersion, latestVersion, release), cause);
	}

	@Override
	public int getExitCode() {
		return 1;
	}
}
