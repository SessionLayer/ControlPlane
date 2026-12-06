package io.sessionlayer.controlplane.ca.backend.azure;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * A JVM running {@link ManagedIdentityJvmMain}: the production Key Vault
 * factory with a managed-identity credential, given the environment that
 * credential reads its token endpoint from.
 *
 * <p>
 * The child's environment is cleared first, so no {@code AZURE_*},
 * {@code MSI_*} or {@code IDENTITY_*} variable on the machine running the tests
 * changes which credential it uses. It resolves host names from its own hosts
 * file only ({@code jdk.net.hosts.file}), which is how the vault's
 * {@code lowkey.localhost} name reaches the emulator on any machine, and it
 * trusts only the emulator's TLS certificate.
 */
final class ManagedIdentityJvm implements AutoCloseable {

	private static final Duration REPLY_TIMEOUT = Duration.ofSeconds(120);
	private static final Pattern FIELD = Pattern.compile("[^\\t\\r\\n]*");

	private static final String LOGBACK = """
			<configuration>
			  <appender name="ERR" class="ch.qos.logback.core.ConsoleAppender">
			    <target>System.err</target>
			    <encoder><pattern>%d{HH:mm:ss.SSS} %-5level %logger{36} - %msg%n</pattern></encoder>
			  </appender>
			  <root level="WARN"><appender-ref ref="ERR"/></root>
			</configuration>
			""";

	private final Process process;
	private final Writer stdin;
	private final BlockingQueue<String> replies = new LinkedBlockingQueue<>();
	private final StringBuffer transcript = new StringBuffer();

	private ManagedIdentityJvm(Process process) {
		this.process = process;
		this.stdin = process.outputWriter(UTF_8);
		Thread reader = Thread.ofPlatform().daemon().name("managed-identity-jvm-output").start(this::readOutput);
		reader.setUncaughtExceptionHandler((t, e) -> transcript.append(e).append('\n'));
	}

	/**
	 * @param identityEndpoint
	 *            {@code IDENTITY_ENDPOINT}, the App Service managed-identity token
	 *            endpoint
	 * @param vaultAddress
	 *            the IP address {@link LowkeyVault#VAULT_HOST} resolves to
	 */
	static ManagedIdentityJvm start(Path workDir, String identityEndpoint, LowkeyVault.Trust trust, String vaultAddress)
			throws IOException {
		Path hosts = workDir.resolve("hosts-" + UUID.randomUUID());
		Files.writeString(hosts, "127.0.0.1 localhost\n" + vaultAddress + " " + LowkeyVault.VAULT_HOST + "\n");
		Path logback = workDir.resolve("logback-child.xml");
		Files.writeString(logback, LOGBACK);
		String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
		ProcessBuilder builder = new ProcessBuilder(java, "-XX:TieredStopAtLevel=1", "-Djdk.net.hosts.file=" + hosts,
				"-Djavax.net.ssl.trustStore=" + trust.path(), "-Djavax.net.ssl.trustStoreType=PKCS12",
				"-Djavax.net.ssl.trustStorePassword=" + trust.password(), "-Dlogback.configurationFile=" + logback,
				"-cp", System.getProperty("java.class.path"), ManagedIdentityJvmMain.class.getName())
				.redirectErrorStream(true);
		Map<String, String> environment = builder.environment();
		String path = environment.get("PATH");
		environment.clear();
		if (path != null) {
			environment.put("PATH", path);
		}
		environment.put("IDENTITY_ENDPOINT", identityEndpoint);
		environment.put("IDENTITY_HEADER", UUID.randomUUID().toString());
		return new ManagedIdentityJvm(builder.start());
	}

	/** Sends one command and waits for its reply. */
	Reply call(String... fields) throws Exception {
		for (String field : fields) {
			if (!FIELD.matcher(field).matches()) {
				throw new IllegalArgumentException("a field cannot carry a tab or line break: " + field);
			}
		}
		stdin.write(String.join("\t", fields) + "\n");
		stdin.flush();
		String reply = replies.poll(REPLY_TIMEOUT.toSeconds(), TimeUnit.SECONDS);
		if (reply == null) {
			throw new IllegalStateException("no reply to " + fields[0] + " within " + REPLY_TIMEOUT + " (alive="
					+ process.isAlive() + "); child output:\n" + transcript);
		}
		return new Reply(List.of(reply.split("\t", -1)));
	}

	/** What the child wrote besides replies: its log, for a failure message. */
	String transcript() {
		return transcript.toString();
	}

	@Override
	public void close() throws Exception {
		stdin.close();
		if (!process.waitFor(10, TimeUnit.SECONDS)) {
			process.destroyForcibly().waitFor(10, TimeUnit.SECONDS);
		}
	}

	private void readOutput() {
		try (BufferedReader out = new BufferedReader(new InputStreamReader(process.getInputStream(), UTF_8))) {
			String line;
			while ((line = out.readLine()) != null) {
				if (line.startsWith(ManagedIdentityJvmMain.REPLY)) {
					replies.add(line.substring(ManagedIdentityJvmMain.REPLY.length()));
				} else {
					transcript.append(line).append('\n');
				}
			}
		} catch (IOException e) {
			transcript.append(e).append('\n');
		}
	}

	/**
	 * {@code ok <values...>}, or
	 * {@code err <exception chain> <retryable> <http status> <message>}.
	 */
	record Reply(List<String> fields) {

		boolean ok() {
			return "ok".equals(fields.getFirst());
		}

		/** The {@code index}th value of a successful reply, counted from 1. */
		String value(int index) {
			if (!ok()) {
				throw new AssertionError("expected success, got " + this);
			}
			return fields.get(index);
		}

		/**
		 * Simple class names from the thrown exception down its causes, joined by
		 * {@code >}.
		 */
		String chain() {
			return failure(1);
		}

		/** {@code true}/{@code false} for a signing failure, else {@code -}. */
		String retryable() {
			return failure(2);
		}

		/** The first HTTP status in the cause chain, else {@code -}. */
		String status() {
			return failure(3);
		}

		String message() {
			return failure(4);
		}

		private String failure(int index) {
			if (ok()) {
				throw new AssertionError("expected a failure, got " + this);
			}
			return fields.get(index);
		}
	}
}
