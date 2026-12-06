package io.sessionlayer.controlplane.ca.backend.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.sessionlayer.controlplane.ca.backend.vault.VaultSshException.Kind;
import io.sessionlayer.controlplane.ca.cert.CertType;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Proxy;
import java.net.ProxySelector;
import java.net.ServerSocket;
import java.net.SocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

/**
 * The transport contract of the Vault client, against a scripted server: what
 * goes on the wire, how every failure is classified, and that no credential
 * escapes - not through a proxy, a redirect, or an error message.
 */
class VaultSshClientTest {

	private static final String TOKEN = "test-token.test-only-token-for-the-stub-0123456789";
	private static final String CA_LINE = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAFC"
			+ "AWwwqYGCetgtDqGNhlXbFqV5J0FfdLfgQRIf8E5jfGLQvi1IWw/xDTx9CTM600RHKk8KCEAoQAjo4vo4P2Y=\n";

	private final ObjectMapper json = new ObjectMapper();
	private VaultStub stub;

	@TempDir
	Path temp;

	@AfterEach
	void stop() {
		if (stub != null) {
			stub.close();
		}
	}

	private VaultSshClient client(String address, Consumer<VaultSshProperties> customize) {
		VaultSshProperties properties = new VaultSshProperties();
		properties.setEnabled(true);
		properties.setAddress(address);
		properties.setAllowInsecureEndpoint(true);
		properties.setTimeout(Duration.ofSeconds(2));
		properties.getAuth().setToken(TOKEN);
		customize.accept(properties);
		return VaultSshClient.create(properties, json, Clock.systemUTC());
	}

	private VaultSshClient client(Consumer<VaultSshProperties> customize) {
		return client(stub.address("http"), customize);
	}

	private VaultSshClient client() {
		return client(properties -> {
		});
	}

	private static String caResponse() {
		return "{\"data\":{\"public_key\":\"" + CA_LINE.replace("\n", "\\n") + "\"}}";
	}

	@Test
	void readsTheMountsCaKeyWithTheTokenAndNothingElse() {
		stub = VaultStub.http().json("GET", "/v1/ssh-session/config/ca", 200, caResponse());

		assertThat(client().caPublicKeyLine("ssh-session")).isEqualTo(CA_LINE);

		VaultStub.Recorded request = stub.requests.get(0);
		assertThat(request.header("X-Vault-Token")).isEqualTo(TOKEN);
		assertThat(request.header("X-Vault-Request")).isEqualTo("true");
		assertThat(request.header("X-Vault-Namespace")).isNull();
		assertThat(request.body()).isEmpty();
	}

	@Test
	void theNamespaceTravelsAsAHeader() {
		stub = VaultStub.http().json("GET", "/v1/ssh-session/config/ca", 200, caResponse());

		client(properties -> properties.setNamespace("/admin/team-a/")).caPublicKeyLine("ssh-session");

		assertThat(stub.requests.get(0).header("X-Vault-Namespace")).isEqualTo("admin/team-a");
	}

	@Test
	void signPostsThePublicKeyAndTheProfileToTheSignEndpoint() {
		stub = VaultStub.http().json("POST", "/v1/ssh-session/sign/session", 200,
				"{\"data\":{\"serial_number\":\"3cf32a7c975f394e\",\"signed_key\":\"cert-line\\n\"}}");

		String line = client().sign("ssh-session", "session", "ecdsa-sha2-nistp256 AAAA",
				new VaultSshEngine.SignRequest(CertType.USER, "sess+alice", List.of("deploy", "dba"), 300, Map.of(),
						Set.of("permit-pty", "permit-port-forwarding")))
				.certificateLine();

		assertThat(line).isEqualTo("cert-line\n");
		VaultStub.Recorded request = stub.requests.get(0);
		assertThat(request.header("Content-Type")).isEqualTo("application/json");
		JsonNode body = json.readTree(request.body());
		assertThat(body.propertyNames()).containsExactlyInAnyOrder("public_key", "cert_type", "key_id",
				"valid_principals", "ttl", "extensions", "critical_options");
		assertThat(body.path("public_key").asString()).isEqualTo("ecdsa-sha2-nistp256 AAAA");
		assertThat(body.path("cert_type").asString()).isEqualTo("user");
		assertThat(body.path("key_id").asString()).isEqualTo("sess+alice");
		assertThat(body.path("valid_principals").asString()).isEqualTo("deploy,dba");
		assertThat(body.path("ttl").asLong()).isEqualTo(300);
		assertThat(body.path("extensions").propertyNames()).containsExactlyInAnyOrder("permit-pty",
				"permit-port-forwarding");
		assertThat(body.path("extensions").path("permit-pty").asString()).isEmpty();
		assertThat(body.path("critical_options").isEmpty()).isTrue();
	}

	/** The role as Vault 2.2.2 reports it ({@code GET <mount>/roles/<role>}). */
	@Test
	void readsTheRoleAsCurrentServersReportIt() {
		stub = VaultStub.http().json("GET", "/v1/ssh-session/roles/session", 200, "{\"data\":{\"algorithm_signer\":"
				+ "\"default\",\"allow_bare_domains\":false,\"allow_empty_principals\":false,\"allow_host_certificates\""
				+ ":false,\"allow_subdomains\":false,\"allow_user_certificates\":true,\"allow_user_key_ids\":true,"
				+ "\"allowed_critical_options\":\"\",\"allowed_domains\":\"\",\"allowed_extensions\":\"permit-pty,"
				+ "permit-port-forwarding,permit-X11-forwarding\",\"allowed_user_key_lengths\":{},\"allowed_users\":"
				+ "\"*\",\"default_critical_options\":{},\"default_extensions\":{\"permit-pty\":\"\"},"
				+ "\"default_user\":\"\",\"key_id_format\":\"\",\"key_type\":\"ca\",\"max_ttl\":0,"
				+ "\"not_before_duration\":120,\"ttl\":300,\"issuer_ref\":\"default\"}}");

		VaultSshRole role = client().readRole("ssh-session", "session");

		assertThat(role).isEqualTo(new VaultSshRole("ca", true, false, true, Duration.ofSeconds(120), Duration.ZERO,
				Map.of("permit-pty", ""), Map.of(), "default", ""));
	}

	/** An OpenBao issuer, read by name: the id it returns is what cannot move. */
	@Test
	void readsAnIssuersIdAndKey() {
		stub = VaultStub.http().json("GET", "/v1/ssh/issuer/users", 200,
				"{\"data\":{\"issuer_id\":"
						+ "\"10e51203-2eaa-bbac-c1ca-cbc947dd0fb2\",\"issuer_name\":\"users\",\"public_key\":\""
						+ CA_LINE.replace("\n", "\\n") + "\"}}");

		VaultSshEngine.Issuer issuer = client().readIssuer("ssh", "users");

		assertThat(issuer.id()).isEqualTo("10e51203-2eaa-bbac-c1ca-cbc947dd0fb2");
		assertThat(issuer.publicKeyLine()).isEqualTo(CA_LINE);
	}

	@Test
	void readsRoleDurationsReportedAsGoDurationStrings() {
		stub = VaultStub.http().json("GET", "/v1/ssh/roles/r", 200,
				"{\"data\":{\"key_type\":\"ca\"," + "\"not_before_duration\":\"2m0s\",\"max_ttl\":\"1h30m\"}}");

		VaultSshRole role = client().readRole("ssh", "r");

		assertThat(role.notBeforeDuration()).isEqualTo(Duration.ofMinutes(2));
		assertThat(role.maxTtl()).isEqualTo(Duration.ofMinutes(90));
		assertThat(role.issuerRef()).isNull();
		assertThat(role.allowUserKeyIds()).as("an absent flag reads as Vault's default").isFalse();
	}

	@Test
	void aRoleDurationThatIsNotADurationIsMalformed() {
		stub = VaultStub.http().json("GET", "/v1/ssh/roles/r", 200,
				"{\"data\":{\"key_type\":\"ca\",\"not_before_duration\":\"soon\"}}");

		assertThat(failure(() -> client().readRole("ssh", "r")).kind()).isEqualTo(Kind.MALFORMED_RESPONSE);
	}

	@Test
	void aSealedVaultIsUnavailableAndItsOwnErrorTextIsKept() {
		stub = VaultStub.http().json("POST", "/v1/ssh/sign/r", 503, "{\"errors\":[\"Vault is sealed\"]}");

		VaultSshException failure = failure(() -> sign(client()));

		assertThat(failure.kind()).isEqualTo(Kind.UNAVAILABLE);
		assertThat(failure.status()).isEqualTo(503);
		assertThat(failure.getMessage()).contains("Vault is sealed");
	}

	@Test
	void statusesAreClassified() {
		stub = VaultStub.http();
		Map<Integer, Kind> expected = Map.of(401, Kind.PERMISSION_DENIED, 403, Kind.PERMISSION_DENIED, 400,
				Kind.REJECTED, 404, Kind.REJECTED, 429, Kind.REJECTED, 500, Kind.SERVER_ERROR, 502, Kind.SERVER_ERROR);
		VaultSshClient client = client();
		expected.forEach((status, kind) -> {
			stub.json("GET", "/v1/ssh/config/ca", status, "{\"errors\":[\"status " + status + "\"]}");
			VaultSshException failure = failure(() -> client.caPublicKeyLine("ssh"));
			assertThat(failure.kind()).as("HTTP %d", status).isEqualTo(kind);
			assertThat(failure.status()).isEqualTo(status);
		});
	}

	/**
	 * A redirect would re-send {@code X-Vault-Token} to whichever host it names, so
	 * it is never followed.
	 */
	@Test
	void aRedirectIsNotFollowedAndTheTokenGoesNowhereElse() {
		try (VaultStub elsewhere = VaultStub.http().json("GET", "/v1/ssh/config/ca", 200, caResponse())) {
			stub = VaultStub.http().on("GET", "/v1/ssh/config/ca", (exchange, request) -> {
				exchange.getResponseHeaders().add("Location", elsewhere.address("http") + "/v1/ssh/config/ca");
				VaultStub.respond(exchange, 307, "");
			});

			assertThat(failure(() -> client().caPublicKeyLine("ssh")).kind()).isEqualTo(Kind.REDIRECTED);
			assertThat(elsewhere.requests).isEmpty();
		}
	}

	@Test
	void aSuccessBodyThatIsNotJsonIsMalformed() {
		stub = VaultStub.http().on("GET", "/v1/ssh/config/ca",
				(exchange, request) -> VaultStub.respond(exchange, 200, "<html>login</html>"));

		assertThat(failure(() -> client().caPublicKeyLine("ssh")).kind()).isEqualTo(Kind.MALFORMED_RESPONSE);
	}

	@Test
	void aSuccessWithoutTheExpectedFieldIsMalformed() {
		stub = VaultStub.http().json("POST", "/v1/ssh/sign/r", 200, "{\"data\":{\"serial_number\":\"1\"}}");

		assertThat(failure(() -> sign(client())).kind()).isEqualTo(Kind.MALFORMED_RESPONSE);
	}

	@Test
	void anOversizedResponseIsRefused() {
		stub = VaultStub.http().on("GET", "/v1/ssh/config/ca",
				(exchange, request) -> VaultStub.respond(exchange, 200, "{\"pad\":\"" + "x".repeat(70_000) + "\"}"));

		assertThat(failure(() -> client().caPublicKeyLine("ssh")).kind()).isEqualTo(Kind.MALFORMED_RESPONSE);
	}

	@Test
	void aServerThatNeverAnswersTimesOutWithinTheBound() {
		stub = VaultStub.http().on("POST", "/v1/ssh/sign/r", (exchange, request) -> sleep(Duration.ofSeconds(10)));
		VaultSshClient client = client(properties -> properties.setTimeout(Duration.ofMillis(500)));

		long started = System.nanoTime();
		VaultSshException failure = failure(() -> sign(client));

		assertThat(failure.kind()).isEqualTo(Kind.TIMEOUT);
		assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(5));
	}

	/**
	 * The JDK request timeout stops once headers arrive; the whole-exchange bound
	 * is what stops a body that never ends.
	 */
	@Test
	void aBodyThatNeverFinishesTimesOutWithinTheBound() {
		stub = VaultStub.http().on("POST", "/v1/ssh/sign/r", (exchange, request) -> {
			exchange.sendResponseHeaders(200, 0);
			OutputStream body = exchange.getResponseBody();
			body.write("{\"data\":".getBytes(StandardCharsets.UTF_8));
			body.flush();
			sleep(Duration.ofSeconds(10));
		});
		VaultSshClient client = client(properties -> properties.setTimeout(Duration.ofMillis(500)));

		long started = System.nanoTime();
		VaultSshException failure = failure(() -> sign(client));

		assertThat(failure.kind()).isEqualTo(Kind.TIMEOUT);
		assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(5));
	}

	@Test
	void aServerThatIsNotThereIsUnreachable() throws IOException {
		int port;
		try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
			port = socket.getLocalPort();
		}

		VaultSshException failure = failure(() -> client("http://127.0.0.1:" + port, properties -> {
		}).caPublicKeyLine("ssh"));

		assertThat(failure.kind()).isEqualTo(Kind.UNREACHABLE);
		assertThat(failure.status()).isEqualTo(-1);
	}

	/**
	 * Error text is kept for the operator, but a server - or anything posing as one
	 * - that echoes the token back cannot put it in a log line.
	 */
	@Test
	void errorTextThatEchoesTheTokenIsScrubbed() {
		stub = VaultStub.http().on("POST", "/v1/ssh/sign/r",
				(exchange, request) -> VaultStub.respond(exchange, 400, "{\"errors\":[\"bad request from token "
						+ request.header("X-Vault-Token") + "\\u0007\\n\\tinjected log line\"]}"));

		VaultSshException failure = failure(() -> sign(client()));

		assertThat(failure.getMessage()).doesNotContain(TOKEN).contains("[redacted]").doesNotContain("\n")
				.doesNotContain("\u0007");
	}

	@Test
	void errorTextIsBounded() {
		stub = VaultStub.http().json("POST", "/v1/ssh/sign/r", 400, "{\"errors\":[\"" + "e".repeat(5000) + "\"]}");

		assertThat(failure(() -> sign(client())).getMessage().length()).isLessThan(600);
	}

	@Test
	void anErrorBodyThatIsNotVaultsShapeIsNotQuoted() {
		stub = VaultStub.http().on("POST", "/v1/ssh/sign/r",
				(exchange, request) -> VaultStub.respond(exchange, 502, "<html>proxy secret page</html>"));

		assertThat(failure(() -> sign(client())).getMessage()).doesNotContain("proxy secret page")
				.contains("no error detail");
	}

	/**
	 * The JDK client otherwise routes through the JVM-wide default selector, i.e.
	 * whatever {@code https.proxyHost} names, token included.
	 */
	@Test
	void theJvmDefaultProxySelectorIsNeverConsulted() {
		stub = VaultStub.http().json("GET", "/v1/ssh/config/ca", 200, caResponse());
		AtomicInteger consulted = new AtomicInteger();
		ProxySelector original = ProxySelector.getDefault();
		ProxySelector.setDefault(new ProxySelector() {
			@Override
			public List<Proxy> select(URI uri) {
				consulted.incrementAndGet();
				return List.of(Proxy.NO_PROXY);
			}

			@Override
			public void connectFailed(URI uri, SocketAddress address, IOException failure) {
			}
		});
		try {
			client().caPublicKeyLine("ssh");
		} finally {
			ProxySelector.setDefault(original);
		}

		assertThat(consulted).hasValue(0);
	}

	@Test
	void aRefusedStaticTokenIsNotRetried() {
		stub = VaultStub.http().json("GET", "/v1/ssh/config/ca", 403, "{\"errors\":[\"permission denied\"]}");

		assertThat(failure(() -> client().caPublicKeyLine("ssh")).kind()).isEqualTo(Kind.PERMISSION_DENIED);
		assertThat(stub.requests).hasSize(1);
	}

	@Test
	void aTokenFileIsReadOnEveryCallAndARotatedTokenIsRetried() throws IOException {
		Path tokenFile = temp.resolve("token");
		Files.writeString(tokenFile, "test-token.first-token-value\n");
		Files.setPosixFilePermissions(tokenFile, PosixFilePermissions.fromString("rw-------"));
		stub = VaultStub.http().on("GET", "/v1/ssh/config/ca", (exchange, request) -> {
			if ("test-token.second-token-value".equals(request.header("X-Vault-Token"))) {
				VaultStub.respond(exchange, 200, caResponse());
			} else {
				// The agent rewrites the sink between the read and the refusal.
				Files.writeString(tokenFile, "test-token.second-token-value\n");
				VaultStub.respond(exchange, 403, "{\"errors\":[\"permission denied\"]}");
			}
		});
		VaultSshClient client = client(properties -> {
			properties.getAuth().setToken(null);
			properties.getAuth().setTokenFile(tokenFile.toString());
		});

		assertThat(client.caPublicKeyLine("ssh")).isEqualTo(CA_LINE);

		assertThat(stub.requests).extracting(request -> request.header("X-Vault-Token"))
				.containsExactly("test-token.first-token-value", "test-token.second-token-value");
	}

	/**
	 * The token in the file is the Control Plane's authority to sign: a file any
	 * local user can read is refused before it is read or sent.
	 */
	@Test
	void aWorldReadableTokenFileIsRefused() throws IOException {
		Path tokenFile = temp.resolve("token");
		Files.writeString(tokenFile, "test-token.world-readable\n");
		Files.setPosixFilePermissions(tokenFile, PosixFilePermissions.fromString("rw-r--r--"));
		stub = VaultStub.http().json("GET", "/v1/ssh/config/ca", 200, caResponse());

		VaultSshException failure = failure(() -> client(properties -> {
			properties.getAuth().setToken(null);
			properties.getAuth().setTokenFile(tokenFile.toString());
		}).caPublicKeyLine("ssh"));

		assertThat(failure.kind()).isEqualTo(Kind.CREDENTIALS_UNAVAILABLE);
		assertThat(failure.getMessage()).contains("readable by every local user").contains("0600")
				.doesNotContain("world-readable");
		assertThat(stub.requests).isEmpty();
	}

	/** Vault Agent's default sink mode is 0640: used, with a warning. */
	@ParameterizedTest
	@ValueSource(strings = {"rw-------", "r--------", "rw-r-----"})
	void anOwnerOrGroupReadableTokenFileIsUsed(String mode) throws IOException {
		Path tokenFile = temp.resolve("token-" + mode.replace('-', '_'));
		Files.writeString(tokenFile, "test-token.private\n");
		Files.setPosixFilePermissions(tokenFile, PosixFilePermissions.fromString(mode));
		stub = VaultStub.http().json("GET", "/v1/ssh/config/ca", 200, caResponse());

		client(properties -> {
			properties.getAuth().setToken(null);
			properties.getAuth().setTokenFile(tokenFile.toString());
		}).caPublicKeyLine("ssh");

		assertThat(stub.requests.get(0).header("X-Vault-Token")).isEqualTo("test-token.private");
	}

	@Test
	void aWorldReadableSecretIdFileIsRefusedBeforeLogin() throws IOException {
		Path secretIdFile = temp.resolve("secret-id");
		Files.writeString(secretIdFile, "secret-id-from-file\n");
		Files.setPosixFilePermissions(secretIdFile, PosixFilePermissions.fromString("rw-rw-r--"));
		stub = VaultStub.http();

		VaultSshException failure = failure(() -> client(properties -> {
			properties.getAuth().setToken(null);
			properties.getAuth().setMethod(VaultSshProperties.AuthMethod.APPROLE);
			properties.getAuth().getApprole().setRoleId("role-id-for-test");
			properties.getAuth().getApprole().setSecretIdFile(secretIdFile.toString());
		}).caPublicKeyLine("ssh"));

		assertThat(failure.kind()).isEqualTo(Kind.CREDENTIALS_UNAVAILABLE);
		assertThat(stub.requests).isEmpty();
	}

	/**
	 * A token file with a line break inside the value: the JDK would refuse the
	 * header and quote the whole value in its message. Refused before any request,
	 * and nothing in the failure carries the value.
	 */
	@Test
	void aTokenFileWithAControlCharacterInsideTheValueIsRefusedWithoutEchoingIt() throws IOException {
		Path tokenFile = temp.resolve("token-newline");
		Files.writeString(tokenFile, "test-token.first-half\nsecond-half-of-token\n");
		Files.setPosixFilePermissions(tokenFile, PosixFilePermissions.fromString("rw-------"));
		stub = VaultStub.http();

		VaultSshException failure = failure(() -> client(properties -> {
			properties.getAuth().setToken(null);
			properties.getAuth().setTokenFile(tokenFile.toString());
		}).caPublicKeyLine("ssh"));

		assertThat(failure.kind()).isEqualTo(Kind.CREDENTIALS_UNAVAILABLE);
		assertThat(failure.getMessage()).contains("holds characters a Vault credential cannot contain");
		assertThat(chainText(failure)).doesNotContain("first-half").doesNotContain("second-half-of-token");
		assertThat(stub.requests).isEmpty();
	}

	/**
	 * The last line of defence, for a credential that reached a request some other
	 * way: the JDK's refusal quotes the header value, so it is reported without the
	 * exception and never chained.
	 */
	@Test
	void aCredentialThatCannotBeAHeaderIsRefusedWithoutTheJdkMessage() {
		stub = VaultStub.http();
		VaultSshClient client = new VaultSshClient(URI.create(stub.address("http")), null, Duration.ofSeconds(2),
				java.net.http.HttpClient.newBuilder().proxy(java.net.http.HttpClient.Builder.NO_PROXY).build(), json,
				new VaultSshCredentials.StaticToken("test-token.first\r\nsecond"));

		VaultSshException failure = failure(() -> client.caPublicKeyLine("ssh"));

		assertThat(failure.kind()).isEqualTo(Kind.CREDENTIALS_UNAVAILABLE);
		assertThat(failure.getCause()).isNull();
		assertThat(chainText(failure)).doesNotContain("test-token.first").doesNotContain("second");
		assertThat(stub.requests).isEmpty();
	}

	/**
	 * A client token from the server is a credential too, and goes into a header.
	 */
	@Test
	void anAppRoleLoginReturningAClientTokenWithAControlCharacterIsRefusedWithoutEchoingIt() {
		stub = VaultStub.http().json("POST", "/v1/auth/approle/login", 200,
				login("test-token.issued\\r\\nInjected: header", 1200));

		VaultSshException failure = failure(() -> client(appRole("secret-id-value-for-test")).caPublicKeyLine("ssh"));

		assertThat(failure.kind()).isEqualTo(Kind.MALFORMED_RESPONSE);
		assertThat(chainText(failure)).doesNotContain("test-token.issued").doesNotContain("Injected");
		assertThat(stub.requests).extracting(VaultStub.Recorded::path).containsExactly("/v1/auth/approle/login");
	}

	private static String chainText(Throwable failure) {
		StringBuilder text = new StringBuilder();
		for (Throwable t = failure; t != null; t = t.getCause()) {
			text.append(t).append('\n');
		}
		return text.toString();
	}

	@Test
	void anUnreadableTokenFileIsACredentialFailureNamingThePathButNoContent() {
		stub = VaultStub.http();
		Path missing = temp.resolve("missing-token");

		VaultSshException failure = failure(() -> client(properties -> {
			properties.getAuth().setToken(null);
			properties.getAuth().setTokenFile(missing.toString());
		}).caPublicKeyLine("ssh"));

		assertThat(failure.kind()).isEqualTo(Kind.CREDENTIALS_UNAVAILABLE);
		assertThat(failure.getMessage()).contains(missing.toString());
		assertThat(stub.requests).isEmpty();
	}

	private Consumer<VaultSshProperties> appRole(String secretId) {
		return properties -> {
			properties.getAuth().setToken(null);
			properties.getAuth().setMethod(VaultSshProperties.AuthMethod.APPROLE);
			properties.getAuth().getApprole().setRoleId("role-id-for-test");
			properties.getAuth().getApprole().setSecretId(secretId);
		};
	}

	private static String login(String token, long lease) {
		return "{\"auth\":{\"client_token\":\"" + token + "\",\"lease_duration\":" + lease + ",\"renewable\":true}}";
	}

	@Test
	void appRoleLogsInOnceAndUsesTheTokenItWasIssued() {
		stub = VaultStub.http()
				.json("POST", "/v1/auth/approle/login", 200, login("test-token.approle-issued-token", 1200))
				.json("GET", "/v1/ssh/config/ca", 200, caResponse());
		VaultSshClient client = client(appRole("secret-id-value-for-test"));

		client.caPublicKeyLine("ssh");
		client.caPublicKeyLine("ssh");

		assertThat(stub.requests).extracting(VaultStub.Recorded::path).containsExactly("/v1/auth/approle/login",
				"/v1/ssh/config/ca", "/v1/ssh/config/ca");
		VaultStub.Recorded loginRequest = stub.requests.get(0);
		assertThat(loginRequest.header("X-Vault-Token")).isNull();
		JsonNode body = json.readTree(loginRequest.body());
		assertThat(body.path("role_id").asString()).isEqualTo("role-id-for-test");
		assertThat(body.path("secret_id").asString()).isEqualTo("secret-id-value-for-test");
		assertThat(stub.requests.get(1).header("X-Vault-Token")).isEqualTo("test-token.approle-issued-token");
	}

	@Test
	void appRoleLogsInAgainWhenItsTokenIsRefused() {
		AtomicInteger logins = new AtomicInteger();
		stub = VaultStub.http()
				.on("POST", "/v1/auth/approle/login",
						(exchange, request) -> VaultStub.respond(exchange, 200,
								login("test-token.approle-token-" + logins.incrementAndGet(), 1200)))
				.on("GET", "/v1/ssh/config/ca", (exchange, request) -> {
					if ("test-token.approle-token-1".equals(request.header("X-Vault-Token"))) {
						VaultStub.respond(exchange, 403, "{\"errors\":[\"permission denied\"]}");
					} else {
						VaultStub.respond(exchange, 200, caResponse());
					}
				});

		assertThat(client(appRole("secret-id-value-for-test")).caPublicKeyLine("ssh")).isEqualTo(CA_LINE);
		assertThat(logins).hasValue(2);
	}

	@Test
	void aLoginErrorThatEchoesTheSecretIdIsScrubbed() {
		stub = VaultStub.http().on("POST", "/v1/auth/approle/login",
				(exchange, request) -> VaultStub.respond(exchange, 400, "{\"errors\":[\"invalid secret id "
						+ json.readTree(request.body()).path("secret_id").asString() + "\"]}"));

		VaultSshException failure = failure(() -> client(appRole("secret-id-value-for-test")).caPublicKeyLine("ssh"));

		assertThat(failure.kind()).isEqualTo(Kind.REJECTED);
		assertThat(failure.getMessage()).doesNotContain("secret-id-value-for-test").contains("[redacted]");
	}

	@Test
	void httpsWithTheConfiguredCaBundleIsTrusted() {
		VaultTestTls.Identity identity = VaultTestTls.forLoopback();
		stub = VaultStub.https(identity.serverContext()).json("GET", "/v1/ssh/config/ca", 200, caResponse());
		Path bundle = identity.writePem(temp);

		assertThat(client(stub.address("https"), properties -> properties.getTls().setCaFile(bundle.toString()))
				.caPublicKeyLine("ssh")).isEqualTo(CA_LINE);
	}

	@Test
	void httpsToAServerTheBundleDoesNotTrustFailsTheHandshake() {
		VaultTestTls.Identity identity = VaultTestTls.forLoopback();
		stub = VaultStub.https(identity.serverContext()).json("GET", "/v1/ssh/config/ca", 200, caResponse());

		// No ca-file: the JDK's default trust does not include the test CA.
		VaultSshException failure = failure(() -> client(stub.address("https"), properties -> {
		}).caPublicKeyLine("ssh"));

		assertThat(failure.kind()).isEqualTo(Kind.TLS);
		assertThat(stub.requests).isEmpty();
	}

	@Test
	void httpsToATrustedCertificateForAnotherHostFailsTheHandshake() {
		VaultTestTls.Identity identity = VaultTestTls.forOtherHost();
		stub = VaultStub.https(identity.serverContext()).json("GET", "/v1/ssh/config/ca", 200, caResponse());
		Path bundle = identity.writePem(temp);

		VaultSshException failure = failure(
				() -> client(stub.address("https"), properties -> properties.getTls().setCaFile(bundle.toString()))
						.caPublicKeyLine("ssh"));

		assertThat(failure.kind()).isEqualTo(Kind.TLS);
		assertThat(stub.requests).isEmpty();
	}

	private static VaultSshEngine.SignedCertificate sign(VaultSshClient client) {
		return client.sign("ssh", "r", "ecdsa-sha2-nistp256 AAAA",
				new VaultSshEngine.SignRequest(CertType.USER, "k", List.of("deploy"), 300, Map.of(), Set.of()));
	}

	private static VaultSshException failure(Runnable call) {
		VaultSshException failure = catchThrowableOfType(VaultSshException.class, call::run);
		assertThat(failure).as("the call must fail with a VaultSshException").isNotNull();
		return failure;
	}

	private static void sleep(Duration duration) {
		try {
			Thread.sleep(duration);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
		}
	}
}
