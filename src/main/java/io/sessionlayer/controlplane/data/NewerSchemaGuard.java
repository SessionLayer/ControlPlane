package io.sessionlayer.controlplane.data;

import io.sessionlayer.controlplane.config.ComponentDescriptor;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.MigrationInfo;
import org.flywaydb.core.api.MigrationInfoService;
import org.flywaydb.core.api.MigrationState;
import org.flywaydb.core.api.MigrationVersion;
import org.flywaydb.core.api.exception.FlywayValidateException;
import org.springframework.boot.flyway.autoconfigure.FlywayMigrationStrategy;
import org.springframework.stereotype.Component;

/**
 * Refuses to start on a database a newer release has migrated (NFR-7): one
 * whose schema history holds an applied migration newer than every migration
 * this build ships, a future migration in Flyway's terms. Migrations only go
 * forward, so this release cannot run on that schema; going back means
 * restoring the backup taken before the upgrade.
 *
 * <p>
 * Spring Boot runs Flyway through this strategy on every start, with or without
 * migrations to apply. The check reads the schema history before Flyway
 * migrates, so it changes nothing in the database, and it holds whatever
 * {@code spring.flyway.validate-on-migrate} and
 * {@code spring.flyway.ignore-migration-patterns} say. Flyway's own validation
 * no longer ignores a future migration either: when a newer release migrates
 * the database between the check and the migration, that validation fails, and
 * the failure is reported as this refusal.
 *
 * <p>
 * The check runs only at startup. A Control Plane that is running when a newer
 * release migrates the database keeps serving until it restarts, which keeps
 * the old replicas up through a rolling upgrade.
 */
@Component
class NewerSchemaGuard implements FlywayMigrationStrategy {

	private final ComponentDescriptor component;

	NewerSchemaGuard(ComponentDescriptor component) {
		this.component = component;
	}

	@Override
	public void migrate(Flyway flyway) {
		refuseNewerSchema(flyway.info(), null);
		try {
			flyway.migrate();
		} catch (FlywayValidateException e) {
			refuseNewerSchema(flyway.info(), e);
			throw e;
		}
	}

	/**
	 * Throws {@link NewerSchemaException} when the database has applied, or failed,
	 * a migration newer than every one this build ships.
	 */
	void refuseNewerSchema(MigrationInfoService info, Throwable cause) {
		MigrationVersion database = null;
		MigrationVersion latest = null;
		for (MigrationInfo migration : info.all()) {
			MigrationVersion version = migration.getVersion();
			MigrationState state = migration.getState();
			if (version == null) {
				continue; // a repeatable migration
			}
			if (state == MigrationState.FUTURE_SUCCESS || state == MigrationState.FUTURE_FAILED) {
				database = newer(database, version);
			} else if (state.isResolved()) {
				latest = newer(latest, version);
			}
		}
		if (database != null) {
			String shipped = latest == null ? "none" : latest.getVersion();
			throw new NewerSchemaException(database.getVersion(), shipped, component.version(), cause);
		}
	}

	private static MigrationVersion newer(MigrationVersion current, MigrationVersion candidate) {
		return current == null || candidate.compareTo(current) > 0 ? candidate : current;
	}
}
