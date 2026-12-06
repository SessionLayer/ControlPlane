package io.sessionlayer.controlplane.support;

/**
 * The connection budget of the database {@link AbstractAuthIT} shares across
 * the suite. Spring keeps up to 32 application contexts cached, each with its
 * own R2DBC pool against that one container, and the cross-replica test starts
 * one more application by hand. At the production pool size (20) that is 660
 * connections against 497 usable ones, so a run that warms enough pools fails a
 * late context with {@code 53300}. A separate class so that checking the
 * numbers does not start the container.
 */
public final class TestConnectionBudget {

	/** The container's {@code max_connections}. */
	public static final int MAX_CONNECTIONS = 500;

	/** Postgres's default {@code superuser_reserved_connections}. */
	public static final int SUPERUSER_RESERVED = 3;

	/**
	 * {@code spring.r2dbc.pool.max-size} for every application on that container.
	 */
	public static final int POOL_MAX_SIZE = 10;

	private TestConnectionBudget() {
	}
}
