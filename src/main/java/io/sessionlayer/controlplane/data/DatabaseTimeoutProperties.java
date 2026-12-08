package io.sessionlayer.controlplane.data;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Server-side bounds on the Control Plane's own database work
 * ({@code sessionlayer.database.*}): Postgres's {@code statement_timeout} and
 * {@code lock_timeout}.
 *
 * <p>
 * The runtime values apply to every connection of the R2DBC pool. The request
 * deadlines ({@code sessionlayer.mtls.rpc-timeout},
 * {@code sessionlayer.web.request-timeout}) stop the caller waiting, but not
 * the query: a statement wedged on a lock or a stalled scan keeps its backend
 * and its pooled connection until Postgres ends it, and a few of them exhaust
 * the pool. With these set, Postgres ends it within the bound.
 *
 * <p>
 * The migration values apply to Flyway's connection, which runs as the database
 * owner and needs a longer budget than a request does.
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

	/**
	 * The bounds on Flyway's connection
	 * ({@code sessionlayer.database.migration.*}).
	 */
	public static class Migration {

		/**
		 * Longest a single migration statement may run. A schema change that rewrites a
		 * large table needs far longer than a request does.
		 */
		private Duration statementTimeout = Duration.ofMinutes(30);

		/**
		 * Longest a migration statement may wait for a lock. A schema change queued
		 * behind a long reader holds up every query behind it, so it fails instead, and
		 * the next start retries the migration. Longer than the runtime statement
		 * timeout, so it outlasts any runtime statement that holds the lock.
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
