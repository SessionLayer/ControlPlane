package io.sessionlayer.controlplane;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.jdbc.autoconfigure.DataSourceAutoConfiguration;

/**
 * {@link DataSourceAutoConfiguration} is excluded on purpose: the runtime uses
 * Postgres only over R2DBC, so there must be no blocking JDBC
 * {@code DataSource} on the request path. Flyway (JDBC-only) builds its own
 * from {@code spring.flyway.*} at startup.
 */
@SpringBootApplication(exclude = DataSourceAutoConfiguration.class)
public class ControlplaneApplication {

	public static void main(String[] args) {
		SpringApplication.run(ControlplaneApplication.class, args);
	}
}
