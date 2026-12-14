package io.sessionlayer.controlplane.data;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Postgres {@code statement_timeout} and {@code lock_timeout} for the Control
 * Plane's own database work ({@code sessionlayer.database.*}).
 *
 * <p>
 * The runtime values apply to every R2DBC pool connection. The request
 * deadlines ({@code sessionlayer.mtls.rpc-timeout},
 * {@code sessionlayer.web.request-timeout}) stop the caller waiting, not the
 * query: a statement wedged on a lock keeps its pooled connection until
 * Postgres ends it, and a few of them exhaust the pool.
 *
 * <p>
 * The migration values apply to Flyway's connection (the database owner), which
 * needs a longer budget than a request.
 */
@ConfigurationProperties(prefix = "sessionlayer.database")
public class DatabaseTimeoutProperties {

	/**
	 * Longest a single runtime statement may run, lock waits included. Shorter than
	 * both request deadlines, which default to 15 seconds, so a request whose
	 * statement is cut short can still answer.
	 */
	private Duration statementTimeout = Duration.ofSeconds(10);

	/**
	 * Longest a runtime statement may wait for any one lock: a row, a table or an
	 * advisory lock. At most the statement timeout.
	 */
	private Duration lockTimeout = Duration.ofSeconds(5);

	private final Migration migration = new Migration();

	public Duration getStatementTimeout() {
		return statementTimeout;
	}

	public void setStatementTimeout(Duration statementTimeout) {
		this.statementTimeout = statementTimeout;
	}

	public Duration getLockTimeout() {
		return lockTimeout;
	}

	public void setLockTimeout(Duration lockTimeout) {
		this.lockTimeout = lockTimeout;
	}

	public Migration getMigration() {
		return migration;
	}

	public static class Migration {

		/** Longest a single migration statement may run; a table rewrite is slow. */
		private Duration statementTimeout = Duration.ofMinutes(30);

		/**
		 * Longest a migration statement may wait for a lock. One queued behind a long
		 * reader blocks every query behind it, so it fails and the next start retries.
		 * Longer than the runtime statement timeout, so it outlasts any runtime
		 * statement holding the lock.
		 */
		private Duration lockTimeout = Duration.ofSeconds(30);

		public Duration getStatementTimeout() {
			return statementTimeout;
		}

		public void setStatementTimeout(Duration statementTimeout) {
			this.statementTimeout = statementTimeout;
		}

		public Duration getLockTimeout() {
			return lockTimeout;
		}

		public void setLockTimeout(Duration lockTimeout) {
			this.lockTimeout = lockTimeout;
		}
	}
}
