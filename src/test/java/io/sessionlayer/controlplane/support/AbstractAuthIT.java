package io.sessionlayer.controlplane.support;

import io.r2dbc.spi.ConnectionFactories;
import io.r2dbc.spi.ConnectionFactoryOptions;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.postgresql.PostgreSQLContainer;

@SpringBootTest(properties = {"sessionlayer.mtls.server.port=0", "sessionlayer.auth.token-endpoint.max=1000000"})
public abstract class AbstractAuthIT {

	@SuppressWarnings("resource")
	/**
	 * One database for every context these tests cache, each holding a pooled set
	 * of connections (plus a second application context in the cross-replica test),
	 * so the default 100 connections run out as the suite grows. The pools are
	 * sized to fit: see {@link TestConnectionBudget}.
	 */
	protected static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(TestImages.postgres())
			.withDatabaseName("sessionlayer").withUsername("sessionlayer").withPassword("sessionlayer").withCommand(
					"postgres", "-c", "fsync=off", "-c", "max_connections=" + TestConnectionBudget.MAX_CONNECTIONS);

	static {
		POSTGRES.start();
	}

	@DynamicPropertySource
	static void properties(DynamicPropertyRegistry registry) {
		registry.add("spring.r2dbc.url", () -> String.format("r2dbc:postgresql://%s:%d/%s", POSTGRES.getHost(),
				POSTGRES.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT), POSTGRES.getDatabaseName()));
		registry.add("spring.r2dbc.username", () -> "cp_runtime");
		registry.add("spring.r2dbc.password", () -> "cp_runtime");
		registry.add("spring.r2dbc.pool.max-size", () -> TestConnectionBudget.POOL_MAX_SIZE);
		registry.add("spring.flyway.url", POSTGRES::getJdbcUrl);
		registry.add("spring.flyway.user", POSTGRES::getUsername);
		registry.add("spring.flyway.password", POSTGRES::getPassword);
		registry.add("spring.flyway.placeholders.cpRuntimePassword", () -> "cp_runtime");
		registry.add("sessionlayer.coldstart.enabled", () -> "false");
		registry.add("sessionlayer.mtls.server.enabled", () -> "false");
		registry.add("sessionlayer.ca.local.allow-dev-kek", () -> "true");
		// An RFC 8414 issuer identifier, so private_key_jwt and the metadata are on.
		registry.add("sessionlayer.machine.issuer", () -> ISSUER);
	}

	protected static final String ISSUER = "https://cp.it.example";

	/**
	 * The database owner, for what the runtime role may not do: restoring shared
	 * settings a test ratcheted (a shorter retention, a WORM mode moved back).
	 */
	protected static DatabaseClient ownerDb() {
		return DatabaseClient.create(ConnectionFactories.get(ConnectionFactoryOptions.builder()
				.option(ConnectionFactoryOptions.DRIVER, "postgresql")
				.option(ConnectionFactoryOptions.HOST, POSTGRES.getHost())
				.option(ConnectionFactoryOptions.PORT, POSTGRES.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT))
				.option(ConnectionFactoryOptions.DATABASE, POSTGRES.getDatabaseName())
				.option(ConnectionFactoryOptions.USER, POSTGRES.getUsername())
				.option(ConnectionFactoryOptions.PASSWORD, POSTGRES.getPassword()).build()));
	}
}
