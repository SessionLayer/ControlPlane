package io.sessionlayer.controlplane.data;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.ControlplaneApplication;
import java.io.BufferedReader;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.regex.Pattern;
import org.flywaydb.core.Flyway;
import org.flywaydb.core.api.MigrationVersion;
import org.flywaydb.core.api.configuration.FluentConfiguration;
import org.flywaydb.core.api.output.ValidateResult;
import org.flywaydb.core.api.pattern.ValidatePattern;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * W-105 (NFR-7, anti-rollback): a Control Plane refuses to start on a database
 * a newer release has migrated, and still starts on a current, an older or an
 * empty one, migrating the last two. Each case gets a database of its own on
 * the shared Postgres. A newer release is recorded the way Flyway sees one: an
 * applied migration in the schema history, one version past the newest this
 * build ships.
 */
class NewerSchemaRefusalIT extends AbstractDataIT {

	/** How long the refused Control Plane may take to exit. */
	private static final Duration EXIT_WITHIN = Duration.ofMinutes(3);

	private static final String STARTED = "Started ControlplaneApplication";

	/** A log event at ERROR in Spring Boot's console format. */
	private static final Pattern ERROR_EVENT = Pattern.compile("^\\S+\\s+ERROR\\s+\\d+\\s+---\\s");

	private static final String HISTORY = """
			SELECT version, script, success FROM flyway_schema_history ORDER BY installed_rank""";

	private static final String NEWER_MIGRATION = """
			INSERT INTO flyway_schema_history (installed_rank, version, description, type, script,
			    checksum, installed_by, execution_time, success)
			SELECT max(installed_rank) + 1, ?, 'from a newer release', 'SQL', ?, 1, current_user, 1, true
			FROM flyway_schema_history""";

	/** The application's Flyway, configured as application.properties says. */
	@Autowired
	private Flyway flyway;

	/** The newest migration this build ships. */
	private MigrationVersion latest;

	/** The shared database, which the test context migrated, is at it. */
	@BeforeEach
	void newestShippedMigration() {
		latest = flyway.info().current().getVersion();
	}

	/**
	 * The process exits with a failure status before it serves, and says why in one
	 * ERROR event with no stack trace: the two versions, that it is older than the
	 * database, and the way out. It leaves the database as it was.
	 */
	@Test
	void aDatabaseANewerReleaseMigratedIsRefusedBeforeServing() throws Exception {
		String database = createDatabase("newer");
		migrate(database, "latest");
		String newer = recordNewerMigration(database);
		List<String> before = history(database);

		Run run = runInItsOwnJvm(database);

		String output = run.output();
		assertThat(run.started()).as("started on a newer schema; output:%n%s", output).isFalse();
		assertThat(run.exited()).as("still running after %s; output:%n%s", EXIT_WITHIN, output).isTrue();
		assertThat(run.exitStatus()).as("exit status; output:%n%s", output).isNotZero();
		List<String> errors = run.lines().stream().filter(ERROR_EVENT.asPredicate()).toList();
		assertThat(errors).as("ERROR events; output:%n%s", output).hasSize(1);
		String versions = "the database schema is at version " + newer + ", newer than version " + latest.getVersion();
		assertThat(output).contains(versions);
		assertThat(output).contains("This Control Plane is older than the database");
		assertThat(output).contains("restore the backup taken before the upgrade");
		assertThat(output).contains("docs/operations/upgrades.md#rollback");
		assertThat(output).doesNotContain("Exception in thread");
		assertThat(run.lines()).as("no stack trace").noneMatch(line -> line.startsWith("\tat "));
		// Refused before Flyway migrated, which warns about a newer schema and goes on.
		assertThat(output).doesNotContain("newer than the latest available migration");
		assertThat(history(database)).isEqualTo(before);
	}

	/**
	 * Flyway's own validation, which a newer release migrating the database between
	 * the startup check and the migration meets, refuses the newer migration too,
	 * rather than ignoring it as its default does.
	 */
	@Test
	void flywaysOwnValidationNoLongerIgnoresANewerMigration() throws SQLException {
		String database = createDatabase("validate");
		migrate(database, "latest");
		String newer = recordNewerMigration(database);

		ValidatePattern[] ignored = flyway.getConfiguration().getIgnoreMigrationPatterns();
		ValidateResult result = flywayOn(database).ignoreMigrationPatterns(ignored).load().validateWithResult();

		assertThat(result.validationSuccessful).as("validation passed a newer migration").isFalse();
		assertThat(result.getAllErrorMessages()).contains("Detected applied migration not resolved locally: " + newer);
	}

	@Test
	void aDatabaseAtThisReleasesVersionStartsAndIsLeftAsItIs() throws SQLException {
		String database = createDatabase("current");
		migrate(database, "latest");
		List<String> before = history(database);

		try (ConfigurableApplicationContext controlPlane = startInThisJvm(database)) {
			assertThat(controlPlane.isActive()).isTrue();
		}

		assertThat(history(database)).isEqualTo(before);
	}

	@Test
	void anEmptyDatabaseIsMigrated() throws SQLException {
		String database = createDatabase("empty");

		try (ConfigurableApplicationContext controlPlane = startInThisJvm(database)) {
			assertThat(controlPlane.isActive()).isTrue();
		}

		assertThat(history(database)).isEqualTo(history(POSTGRES.getDatabaseName()));
	}

	/** A forward upgrade still applies the migrations the database lacks. */
	@Test
	void aDatabaseAnOlderReleaseMigratedIsUpgraded() throws SQLException {
		String database = createDatabase("older");
		migrate(database, "1");
		assertThat(history(database)).hasSize(1);

		try (ConfigurableApplicationContext controlPlane = startInThisJvm(database)) {
			assertThat(controlPlane.isActive()).isTrue();
		}

		assertThat(history(database)).isEqualTo(history(POSTGRES.getDatabaseName())).hasSizeGreaterThan(1);
	}

	private String recordNewerMigration(String database) throws SQLException {
		String newer = latest.getMajor().add(BigInteger.ONE).toString();
		try (Connection owner = connect(database); PreparedStatement insert = owner.prepareStatement(NEWER_MIGRATION)) {
			insert.setString(1, newer);
			insert.setString(2, "V" + newer + "__from_a_newer_release.sql");
			assertThat(insert.executeUpdate()).isEqualTo(1);
		}
		return newer;
	}

	private static String createDatabase(String purpose) throws SQLException {
		String name = purpose + "_" + UUID.randomUUID().toString().replace("-", "");
		try (Connection owner = connect(POSTGRES.getDatabaseName()); Statement sql = owner.createStatement()) {
			sql.execute("CREATE DATABASE " + name);
		}
		return name;
	}

	/** Migrates as a release whose newest migration is {@code target} would. */
	private static void migrate(String database, String target) {
		flywayOn(database).target(target).load().migrate();
	}

	private static FluentConfiguration flywayOn(String database) {
		FluentConfiguration configuration = Flyway.configure().locations("classpath:db/migration");
		configuration.placeholders(Map.of("cpRuntimePassword", RUNTIME_PASSWORD));
		return configuration.dataSource(jdbcUrl(database), POSTGRES.getUsername(), POSTGRES.getPassword());
	}

	/** Each applied migration, in order: version, script and success. */
	private static List<String> history(String database) throws SQLException {
		List<String> rows = new ArrayList<>();
		try (Connection owner = connect(database); Statement sql = owner.createStatement()) {
			ResultSet history = sql.executeQuery(HISTORY);
			while (history.next()) {
				rows.add(history.getString(1) + " " + history.getString(2) + " " + history.getBoolean(3));
			}
		}
		return rows;
	}

	private static Connection connect(String database) throws SQLException {
		return DriverManager.getConnection(jdbcUrl(database), POSTGRES.getUsername(), POSTGRES.getPassword());
	}

	private static String jdbcUrl(String database) {
		int port = POSTGRES.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT);
		return "jdbc:postgresql://" + POSTGRES.getHost() + ":" + port + "/" + database;
	}

	private static ConfigurableApplicationContext startInThisJvm(String database) {
		String[] args = arguments(database).toArray(String[]::new);
		return new SpringApplicationBuilder(ControlplaneApplication.class).run(args);
	}

	/**
	 * Runs the Control Plane as the image does, in a JVM of its own, until it
	 * exits, it has started or {@link #EXIT_WITHIN} has passed.
	 */
	private static Run runInItsOwnJvm(String database) throws IOException, InterruptedException {
		String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
		String classpath = System.getProperty("java.class.path");
		List<String> command = new ArrayList<>(List.of(java, "-XX:TieredStopAtLevel=1", "-Xmx512m", "-cp", classpath));
		command.add(ControlplaneApplication.class.getName());
		command.addAll(arguments(database));
		ProcessBuilder builder = new ProcessBuilder(command).redirectErrorStream(true);
		// No SPRING_* or SESSIONLAYER_* variable of the machine running the tests
		// reaches the Control Plane's configuration.
		Map<String, String> environment = builder.environment();
		String path = environment.get("PATH");
		environment.clear();
		if (path != null) {
			environment.put("PATH", path);
		}
		Process process = builder.start();
		List<String> lines = Collections.synchronizedList(new ArrayList<>());
		AtomicBoolean started = new AtomicBoolean();
		Runnable copyOutput = () -> read(process, lines, started);
		Thread reader = Thread.ofPlatform().daemon().name("control-plane-output").start(copyOutput);
		long deadline = System.nanoTime() + EXIT_WITHIN.toNanos();
		while (process.isAlive() && !started.get() && System.nanoTime() - deadline < 0) {
			process.waitFor(1, TimeUnit.SECONDS);
		}
		boolean exited = !process.isAlive();
		if (!exited) {
			process.destroyForcibly().waitFor(10, TimeUnit.SECONDS);
		}
		reader.join(Duration.ofSeconds(10));
		return new Run(exited, exited ? process.exitValue() : -1, started.get(), List.copyOf(lines));
	}

	private static void read(Process process, List<String> lines, AtomicBoolean started) {
		try (BufferedReader output = process.inputReader(UTF_8)) {
			String line;
			while ((line = output.readLine()) != null) {
				// Echoed as well, so the CI log shows what an operator sees.
				System.out.println(line);
				lines.add(line);
				if (line.contains(STARTED)) {
					started.set(true);
				}
			}
		} catch (IOException e) {
			lines.add(e.toString());
		}
	}

	/** Command-line arguments, so they outrank application.properties. */
	private static List<String> arguments(String database) {
		int port = POSTGRES.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT);
		Map<String, String> properties = new LinkedHashMap<>();
		properties.put("spring.r2dbc.url", "r2dbc:postgresql://" + POSTGRES.getHost() + ":" + port + "/" + database);
		properties.put("spring.r2dbc.username", RUNTIME_ROLE);
		properties.put("spring.r2dbc.password", RUNTIME_PASSWORD);
		properties.put("spring.r2dbc.pool.initial-size", "1");
		properties.put("spring.r2dbc.pool.max-size", "4");
		properties.put("spring.flyway.url", jdbcUrl(database));
		properties.put("spring.flyway.user", POSTGRES.getUsername());
		properties.put("spring.flyway.password", POSTGRES.getPassword());
		properties.put("spring.flyway.placeholders.cpRuntimePassword", RUNTIME_PASSWORD);
		properties.put("sessionlayer.ca.local.allow-dev-kek", "true");
		properties.put("sessionlayer.coldstart.enabled", "false");
		properties.put("sessionlayer.bootstrap.enabled", "false");
		properties.put("sessionlayer.audit.partition-maintenance.enabled", "false");
		properties.put("sessionlayer.auth.maintenance.enabled", "false");
		properties.put("sessionlayer.mtls.server.enabled", "false");
		properties.put("server.port", "0");
		properties.put("management.health.worm.enabled", "false");
		properties.put("spring.output.ansi.enabled", "never");
		return properties.entrySet().stream().map(e -> "--" + e.getKey() + "=" + e.getValue()).toList();
	}

	/** What the Control Plane did in its own JVM, and every line it wrote. */
	private record Run(boolean exited, int exitStatus, boolean started, List<String> lines) {

		String output() {
			return String.join("\n", lines);
		}
	}
}
