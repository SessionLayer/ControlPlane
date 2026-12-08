package io.sessionlayer.controlplane.data;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.r2dbc.spi.ConnectionFactoryOptions;
import io.sessionlayer.controlplane.mtls.MtlsProperties;
import io.sessionlayer.controlplane.web.RequestDeadlineProperties;
import java.time.Duration;
import org.flywaydb.core.api.configuration.FluentConfiguration;
import org.junit.jupiter.api.Test;

class DatabaseTimeoutConfigurationTest {

	private static final Duration DEADLINE = Duration.ofSeconds(15);

	private final DatabaseTimeoutConfiguration configuration = new DatabaseTimeoutConfiguration();

	private static DatabaseTimeoutProperties runtime(Duration statement, Duration lock) {
		DatabaseTimeoutProperties properties = new DatabaseTimeoutProperties();
		properties.setStatementTimeout(statement);
		properties.setLockTimeout(lock);
		return properties;
	}

	private static MtlsProperties mtls(Duration rpcTimeout) {
		MtlsProperties properties = new MtlsProperties();
		properties.setRpcTimeout(rpcTimeout);
		return properties;
	}

	private static RequestDeadlineProperties web(Duration requestTimeout) {
		RequestDeadlineProperties properties = new RequestDeadlineProperties();
		properties.setRequestTimeout(requestTimeout);
		return properties;
	}

	@Test
	void theDefaultsSitBelowTheRequestDeadlines() {
		DatabaseTimeoutProperties defaults = new DatabaseTimeoutProperties();
		DatabaseTimeoutConfiguration.validateRuntime(defaults, DEADLINE, DEADLINE);
		assertThat(defaults.getStatementTimeout()).isEqualTo(Duration.ofSeconds(10));
		assertThat(defaults.getLockTimeout()).isEqualTo(Duration.ofSeconds(5));
		assertThat(DatabaseTimeoutConfiguration.migrationInitSql(defaults.getMigration()))
				.isEqualTo("SET statement_timeout = 1800000;\nSET lock_timeout = 30000;");
	}

	@Test
	void everyPooledConnectionGetsBothBounds() {
		ConnectionFactoryOptions.Builder builder = ConnectionFactoryOptions.builder();
		configuration.runtimeDatabaseTimeouts(runtime(Duration.ofSeconds(4), Duration.ofMillis(1500)), mtls(DEADLINE),
				web(DEADLINE)).customize(builder);
		ConnectionFactoryOptions options = builder.build();
		assertThat(options.getValue(ConnectionFactoryOptions.STATEMENT_TIMEOUT)).isEqualTo(Duration.ofSeconds(4));
		assertThat(options.getValue(ConnectionFactoryOptions.LOCK_WAIT_TIMEOUT)).isEqualTo(Duration.ofMillis(1500));
	}

	@Test
	void aStatementThatCouldOutliveEitherDeadlineIsRefused() {
		assertThatThrownBy(() -> DatabaseTimeoutConfiguration.validateRuntime(
				runtime(Duration.ofSeconds(15), Duration.ofSeconds(5)), DEADLINE, Duration.ofSeconds(30)))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("sessionlayer.database.statement-timeout")
				.hasMessageContaining("sessionlayer.mtls.rpc-timeout");
		assertThatThrownBy(() -> DatabaseTimeoutConfiguration.validateRuntime(
				runtime(Duration.ofSeconds(12), Duration.ofSeconds(5)), DEADLINE, Duration.ofSeconds(12)))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("sessionlayer.web.request-timeout");
		assertThatThrownBy(() -> configuration.runtimeDatabaseTimeouts(
				runtime(Duration.ofSeconds(10), Duration.ofSeconds(5)), mtls(Duration.ofSeconds(8)), web(DEADLINE)))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("sessionlayer.mtls.rpc-timeout");
	}

	@Test
	void aLockWaitLongerThanTheStatementIsRefused() {
		assertThatThrownBy(() -> DatabaseTimeoutConfiguration
				.validateRuntime(runtime(Duration.ofSeconds(5), Duration.ofSeconds(6)), DEADLINE, DEADLINE))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("sessionlayer.database.lock-timeout");
		DatabaseTimeoutProperties.Migration migration = new DatabaseTimeoutProperties.Migration();
		migration.setStatementTimeout(Duration.ofSeconds(30));
		migration.setLockTimeout(Duration.ofMinutes(1));
		assertThatThrownBy(() -> DatabaseTimeoutConfiguration.migrationInitSql(migration))
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("sessionlayer.database.migration.lock-timeout");
	}

	@Test
	void zeroWhichPostgresReadsAsNoLimitIsRefused() {
		for (Duration none : new Duration[]{Duration.ZERO, Duration.ofNanos(999_999), Duration.ofSeconds(-1)}) {
			assertThatThrownBy(() -> DatabaseTimeoutConfiguration.validateRuntime(runtime(Duration.ofSeconds(10), none),
					DEADLINE, DEADLINE)).isInstanceOf(IllegalStateException.class)
					.hasMessageContaining("at least one millisecond");
			assertThatThrownBy(() -> DatabaseTimeoutConfiguration.validateRuntime(runtime(none, Duration.ofMillis(1)),
					DEADLINE, DEADLINE)).isInstanceOf(IllegalStateException.class)
					.hasMessageContaining("statement-timeout");
			DatabaseTimeoutProperties.Migration migration = new DatabaseTimeoutProperties.Migration();
			migration.setStatementTimeout(none);
			assertThatThrownBy(() -> DatabaseTimeoutConfiguration.migrationInitSql(migration))
					.isInstanceOf(IllegalStateException.class)
					.hasMessageContaining("sessionlayer.database.migration.statement-timeout");
		}
		assertThatThrownBy(() -> DatabaseTimeoutConfiguration.validateRuntime(runtime(null, null), DEADLINE, DEADLINE))
				.isInstanceOf(IllegalStateException.class);
	}

	@Test
	void flywaysConnectionGetsTheMigrationBoundsAheadOfAnyInitSqlOfItsOwn() {
		DatabaseTimeoutProperties properties = new DatabaseTimeoutProperties();
		properties.getMigration().setStatementTimeout(Duration.ofMinutes(5));
		properties.getMigration().setLockTimeout(Duration.ofSeconds(20));

		FluentConfiguration bare = new FluentConfiguration();
		configuration.migrationDatabaseTimeouts(properties).customize(bare);
		assertThat(bare.getInitSql()).isEqualTo("SET statement_timeout = 300000;\nSET lock_timeout = 20000;");

		FluentConfiguration withOwn = new FluentConfiguration().initSql("SET lock_timeout = 45000;");
		configuration.migrationDatabaseTimeouts(properties).customize(withOwn);
		assertThat(withOwn.getInitSql())
				.isEqualTo("SET statement_timeout = 300000;\nSET lock_timeout = 20000;\nSET lock_timeout = 45000;");
	}
}
