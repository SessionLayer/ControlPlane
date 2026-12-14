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
 * Refuses to start on a database a newer release has migrated (NFR-7): its
 * schema history holds an applied migration newer than every one this build
 * ships (a future migration in Flyway's terms). Migrations only go forward;
 * going back means restoring the pre-upgrade backup.
 *
 * <p>
 * The check reads the schema history before Flyway migrates, so it changes
 * nothing and holds whatever {@code spring.flyway.validate-on-migrate} and
 * {@code spring.flyway.ignore-migration-patterns} say. If a newer release
 * migrates between the check and the migration, Flyway's validation fails and
 * is reported as this refusal.
 *
 * <p>
 * Startup only: a running Control Plane keeps serving after a newer release
 * migrates, which keeps old replicas up through a rolling upgrade.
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
