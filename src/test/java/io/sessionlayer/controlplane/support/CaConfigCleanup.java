package io.sessionlayer.controlplane.support;

import org.springframework.r2dbc.core.DatabaseClient;

/**
 * Removes every CA configuration between tests. The database refuses to delete
 * the active CA of a kind (trigger {@code ca_config_keep_active}), so every CA
 * is retired first.
 */
public final class CaConfigCleanup {

	/** Retires every CA. Run before a {@code DELETE FROM config.ca_config}. */
	public static final String RETIRE_ALL = "UPDATE config.ca_config SET rotation_state = 'expired'"
			+ " WHERE rotation_state <> 'expired'";

	private CaConfigCleanup() {
	}

	public static void deleteAll(DatabaseClient db) {
		db.sql(RETIRE_ALL).then().then(db.sql("DELETE FROM config.ca_config").then()).block();
	}
}
