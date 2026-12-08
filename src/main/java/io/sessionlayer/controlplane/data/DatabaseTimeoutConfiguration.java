package io.sessionlayer.controlplane.data;

import io.r2dbc.spi.ConnectionFactoryOptions;
import io.sessionlayer.controlplane.mtls.MtlsProperties;
import io.sessionlayer.controlplane.web.RequestDeadlineProperties;
import java.time.Duration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.flyway.autoconfigure.FlywayConfigurationCustomizer;
import org.springframework.boot.r2dbc.autoconfigure.ConnectionFactoryOptionsBuilderCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Puts {@link DatabaseTimeoutProperties} on the connections: the runtime bounds
 * on every R2DBC pool connection, as startup parameters, and the migration
 * bounds on Flyway's connection, as its init SQL. A configuration in which a
 * runtime statement could outlive the request that issued it is refused at
 * startup.
 */
@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(DatabaseTimeoutProperties.class)
public class DatabaseTimeoutConfiguration {

	@Bean
	ConnectionFactoryOptionsBuilderCustomizer runtimeDatabaseTimeouts(DatabaseTimeoutProperties properties,
			MtlsProperties mtls, RequestDeadlineProperties web) {
		validateRuntime(properties, mtls.getRpcTimeout(), web.getRequestTimeout());
		Duration statement = properties.getStatementTimeout();
		Duration lock = properties.getLockTimeout();
		return builder -> builder.option(ConnectionFactoryOptions.STATEMENT_TIMEOUT, statement)
				.option(ConnectionFactoryOptions.LOCK_WAIT_TIMEOUT, lock);
	}

	@Bean
	FlywayConfigurationCustomizer migrationDatabaseTimeouts(DatabaseTimeoutProperties properties) {
		String initSql = migrationInitSql(properties.getMigration());
		return configuration -> {
			// First, so a spring.flyway.init-sqls an operator sets still has the last word.
			String existing = configuration.getInitSql();
			configuration.initSql(existing == null || existing.isBlank() ? initSql : initSql + "\n" + existing);
		};
	}

	static void validateRuntime(DatabaseTimeoutProperties properties, Duration rpcTimeout, Duration requestTimeout) {
		Duration statement = requirePositive("sessionlayer.database.statement-timeout",
				properties.getStatementTimeout());
		Duration lock = requirePositive("sessionlayer.database.lock-timeout", properties.getLockTimeout());
		requireAtMost("sessionlayer.database.lock-timeout", lock, "sessionlayer.database.statement-timeout", statement);
		requireShorter(statement, "sessionlayer.mtls.rpc-timeout", rpcTimeout);
		requireShorter(statement, "sessionlayer.web.request-timeout", requestTimeout);
	}

	static String migrationInitSql(DatabaseTimeoutProperties.Migration migration) {
		Duration statement = requirePositive("sessionlayer.database.migration.statement-timeout",
				migration.getStatementTimeout());
		Duration lock = requirePositive("sessionlayer.database.migration.lock-timeout", migration.getLockTimeout());
		requireAtMost("sessionlayer.database.migration.lock-timeout", lock,
				"sessionlayer.database.migration.statement-timeout", statement);
		return "SET statement_timeout = " + statement.toMillis() + ";\nSET lock_timeout = " + lock.toMillis() + ";";
	}

	// Postgres takes both in whole milliseconds, and reads 0 as no limit at all.
	private static Duration requirePositive(String key, Duration value) {
		if (value == null || value.toMillis() < 1) {
			throw new IllegalStateException(key + " must be at least one millisecond, not " + value
					+ ": Postgres reads a zero timeout as no limit");
		}
		return value;
	}

	private static void requireAtMost(String key, Duration value, String boundKey, Duration bound) {
		if (value.compareTo(bound) > 0) {
			throw new IllegalStateException(key + " (" + value + ") must not exceed " + boundKey + " (" + bound
					+ "): the statement timeout ends the wait first");
		}
	}

	private static void requireShorter(Duration statement, String deadlineKey, Duration deadline) {
		if (statement.compareTo(deadline) >= 0) {
			throw new IllegalStateException("sessionlayer.database.statement-timeout (" + statement
					+ ") must be shorter than " + deadlineKey + " (" + deadline
					+ "): a statement that outlives the request holds its connection after the caller has gone");
		}
	}
}
