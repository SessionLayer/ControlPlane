package io.sessionlayer.controlplane.support;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.vault.VaultContainer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * A HashiCorp Vault or OpenBao dev server, and the operator-side administration
 * the {@code vault} CA backend tests need: mounting SSH engines, generating
 * CAs, writing roles, sealing. Everything goes through the HTTP API, which both
 * servers share, so one fixture drives both.
 *
 * <p>
 * The Control Plane itself never holds the root token: it authenticates with an
 * AppRole whose policy grants exactly what the backend documents - read on
 * {@code <mount>/config/ca}, {@code <mount>/roles/<role>} and
 * {@code <mount>/issuer/<ref>}, update on {@code <mount>/sign/<role>} - so the
 * tests also prove that policy suffices.
 */
public final class VaultDevServer {

	public static final String CONTROL_PLANE_POLICY = """
			path "+/config/ca" { capabilities = ["read"] }
			path "+/roles/+" { capabilities = ["read"] }
			path "+/issuer/+" { capabilities = ["read"] }
			path "+/sign/+" { capabilities = ["update"] }
			""";

	private static final int PORT = 8200;

	/**
	 * How long the server may take to report itself initialized, unsealed and
	 * active on {@code /v1/sys/health}; a dev server does in about a second.
	 */
	private static final Duration STARTUP_TIMEOUT = Duration.ofSeconds(60);

	/**
	 * The whole of one administrative call, response body included: the dev server
	 * answers in milliseconds, and a call that never completes fails the test
	 * rather than hanging it.
	 */
	private static final Duration EXCHANGE_TIMEOUT = Duration.ofSeconds(30);

	private final String rootToken = "root-" + UUID.randomUUID();
	private final VaultContainer<?> container;
	private final ObjectMapper json = new ObjectMapper();
	private final HttpClient http = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY)
			.connectTimeout(Duration.ofSeconds(10)).build();
	private String roleId;
	private String secretId;

	@SuppressWarnings("resource")
	private VaultDevServer(String image) {
		this.container = new VaultContainer<>(DockerImageName.parse(image).asCompatibleSubstituteFor("hashicorp/vault"))
				.withVaultToken(rootToken)
				.withCommand("server", "-dev", "-dev-root-token-id=" + rootToken, "-dev-listen-address=0.0.0.0:" + PORT)
				.withStartupTimeout(STARTUP_TIMEOUT);
	}

	public static VaultDevServer hashicorpVault() {
		return new VaultDevServer(TestImages.VAULT).start();
	}

	public static VaultDevServer openBao() {
		return new VaultDevServer(TestImages.OPENBAO).start();
	}

	private VaultDevServer start() {
		container.start();
		post("sys/auth/approle", "{\"type\":\"approle\"}");
		post("sys/auth/userpass", "{\"type\":\"userpass\"}");
		writePolicy("sessionlayer-control-plane", CONTROL_PLANE_POLICY);
		post("auth/approle/role/control-plane",
				"{\"token_policies\":[\"sessionlayer-control-plane\"],\"token_ttl\":\"20m\",\"token_max_ttl\":\"1h\"}");
		roleId = get("auth/approle/role/control-plane/role-id").path("data").path("role_id").asString();
		secretId = post("auth/approle/role/control-plane/secret-id", "{}").path("data").path("secret_id").asString();
		return this;
	}

	public String address() {
		return "http://" + container.getHost() + ":" + container.getMappedPort(PORT);
	}

	public String appRoleId() {
		return roleId;
	}

	/**
	 * The AppRole secret id, written to a file the way a secret mount would hold
	 * it.
	 */
	public Path appRoleSecretIdFile() {
		try {
			Path file = Files.createTempFile("vault-secret-id-", ".txt");
			Files.writeString(file, secretId + "\n", StandardCharsets.UTF_8);
			file.toFile().deleteOnExit();
			return file;
		} catch (IOException e) {
			throw new IllegalStateException(e);
		}
	}

	/** Mounts an SSH engine with a freshly generated CA of the given shape. */
	public String mountSshCa(String prefix, String keyType, int keyBits) {
		String mount = mountSsh(prefix);
		generateCa(mount, keyType, keyBits);
		return mount;
	}

	/** Mounts an SSH engine with no CA yet. */
	public String mountSsh(String prefix) {
		String mount = prefix + "-" + UUID.randomUUID().toString().substring(0, 8);
		post("sys/mounts/" + mount, "{\"type\":\"ssh\"}");
		return mount;
	}

	/** OpenBao: generates another issuer on the mount and returns its id. */
	public String generateIssuer(String mount, String name) {
		return post(mount + "/issuers/import/" + name,
				"{\"generate_signing_key\":true,\"key_type\":\"ec\",\"key_bits\":256}").path("data").path("issuer_id")
				.asString();
	}

	/**
	 * OpenBao: moves the mount's default issuer - what a floating role signs with.
	 */
	public void setDefaultIssuer(String mount, String issuerId) {
		post(mount + "/config/issuers", "{\"default\":\"" + issuerId + "\"}");
	}

	public String issuerPublicKeyLine(String mount, String issuerRef) {
		return get(mount + "/issuer/" + issuerRef).path("data").path("public_key").asString().trim();
	}

	/**
	 * The id of the mount's default issuer, or null on a server with one key per
	 * mount.
	 */
	public String defaultIssuerId(String mount) {
		JsonNode id = get(mount + "/config/ca").path("data").path("issuer_id");
		return id.isString() ? id.asString() : null;
	}

	public void generateCa(String mount, String keyType, int keyBits) {
		post(mount + "/config/ca",
				"{\"generate_signing_key\":true,\"key_type\":\"" + keyType + "\",\"key_bits\":" + keyBits + "}");
	}

	/** Deletes the mount's CA key and generates another: an in-place key change. */
	public void replaceCa(String mount) {
		send("DELETE", mount + "/config/ca", null);
		generateCa(mount, "ec", 256);
	}

	public String caPublicKeyLine(String mount) {
		return get(mount + "/config/ca").path("data").path("public_key").asString().trim();
	}

	public void writeRole(String mount, String role, ObjectNode settings) {
		post(mount + "/roles/" + role, json.writeValueAsString(settings));
	}

	public void deleteRole(String mount, String role) {
		send("DELETE", mount + "/roles/" + role, null);
	}

	/**
	 * The inner-leg role the documentation prescribes: a CA role the Control Plane
	 * sets the key id on, with no default extensions or critical options,
	 * back-dating 120 s and a 5 minute TTL.
	 */
	public ObjectNode sessionRole() {
		ObjectNode role = json.createObjectNode();
		role.put("key_type", "ca");
		role.put("allow_user_certificates", true);
		role.put("allowed_users", "*");
		role.put("allow_user_key_ids", true);
		role.put("allowed_extensions", "permit-pty,permit-port-forwarding,permit-X11-forwarding");
		role.putObject("default_extensions");
		role.put("ttl", "5m");
		role.put("not_before_duration", "120s");
		return role;
	}

	public ObjectNode hostRole() {
		ObjectNode role = json.createObjectNode();
		role.put("key_type", "ca");
		role.put("allow_host_certificates", true);
		role.put("allowed_domains", "*");
		role.put("allow_bare_domains", true);
		role.put("allow_subdomains", true);
		role.put("allow_user_key_ids", true);
		role.putObject("default_extensions");
		role.put("ttl", "1h");
		role.put("not_before_duration", "120s");
		return role;
	}

	/**
	 * A user-facing role: users sign their own keys, the principal is their
	 * userpass name, and the key id - the identity the Control Plane resolves - is
	 * derived by Vault from the authenticated token, never chosen by the user.
	 */
	public ObjectNode userRole(String mount) {
		String accessor = get("sys/auth").path("userpass/").path("accessor").asString();
		ObjectNode role = json.createObjectNode();
		String issuer = defaultIssuerId(mount);
		if (issuer != null) {
			// OpenBao: pinned to the issuer's id, so moving the mount's default issuer
			// (or an issuer name) cannot move the role onto another key.
			role.put("issuer_ref", issuer);
		}
		role.put("key_type", "ca");
		role.put("allow_user_certificates", true);
		role.put("allowed_users_template", true);
		role.put("allowed_users", "{{identity.entity.aliases." + accessor + ".name}}");
		role.put("allow_user_key_ids", false);
		role.put("key_id_format", "{{token_display_name}}");
		role.put("allowed_extensions", "permit-pty");
		role.putObject("default_extensions").put("permit-pty", "");
		role.put("ttl", "10m");
		return role;
	}

	/**
	 * A token from a fresh AppRole login allowed to sign on one role. Every such
	 * token - whoever logs in with whichever secret id - has the display name
	 * {@code approle}.
	 */
	public String appRoleToken(String mount, String role) {
		String name = "signer-" + UUID.randomUUID().toString().substring(0, 8);
		writePolicy(name, "path \"" + mount + "/sign/" + role + "\" { capabilities = [\"update\"] }");
		post("auth/approle/role/" + name, "{\"token_policies\":[\"" + name + "\"]}");
		String appRoleId = get("auth/approle/role/" + name + "/role-id").path("data").path("role_id").asString();
		String appSecretId = post("auth/approle/role/" + name + "/secret-id", "{}").path("data").path("secret_id")
				.asString();
		return send("POST", "auth/approle/login",
				"{\"role_id\":\"" + appRoleId + "\",\"secret_id\":\"" + appSecretId + "\"}", null).path("auth")
				.path("client_token").asString();
	}

	/** A plain token (display name {@code token}) allowed to sign on one role. */
	public String plainToken(String mount, String role) {
		String name = "plain-" + UUID.randomUUID().toString().substring(0, 8);
		writePolicy(name, "path \"" + mount + "/sign/" + role + "\" { capabilities = [\"update\"] }");
		return post("auth/token/create", "{\"policies\":[\"" + name + "\"],\"ttl\":\"10m\"}").path("auth")
				.path("client_token").asString();
	}

	/** A userpass user whose policy allows signing on one role, logged in. */
	public String loginUser(String user, String mount, String role) {
		String policy = "user-" + user + "-" + UUID.randomUUID().toString().substring(0, 8);
		writePolicy(policy, "path \"" + mount + "/sign/" + role + "\" { capabilities = [\"update\"] }");
		String password = UUID.randomUUID().toString();
		post("auth/userpass/users/" + user,
				"{\"password\":\"" + password + "\",\"token_policies\":[\"" + policy + "\"]}");
		return send("POST", "auth/userpass/login/" + user, "{\"password\":\"" + password + "\"}", null).path("auth")
				.path("client_token").asString();
	}

	/**
	 * What a user does themselves: sign their own public key with their own token
	 * ({@code null} signs as the operator).
	 */
	public Response signAs(String token, String mount, String role, String publicKeyLine, String principal,
			String keyId) {
		ObjectNode body = json.createObjectNode();
		body.put("public_key", publicKeyLine);
		body.put("valid_principals", principal);
		if (keyId != null) {
			body.put("key_id", keyId);
		}
		return exchange("POST", mount + "/sign/" + role, json.writeValueAsString(body),
				token == null ? rootToken : token);
	}

	public void seal() {
		send("PUT", "sys/seal", null);
	}

	public void unseal() {
		Matcher key = Pattern.compile("Unseal Key: (\\S+)").matcher(container.getLogs());
		if (!key.find()) {
			throw new IllegalStateException("the dev server logged no unseal key");
		}
		exchange("PUT", "sys/unseal", "{\"key\":\"" + key.group(1) + "\"}", null);
	}

	public record Response(int status, JsonNode body) {
	}

	private void writePolicy(String name, String policy) {
		ObjectNode body = json.createObjectNode();
		body.put("policy", policy);
		post("sys/policies/acl/" + name, json.writeValueAsString(body));
	}

	private JsonNode get(String path) {
		return send("GET", path, null);
	}

	private JsonNode post(String path, String body) {
		return send("POST", path, body);
	}

	private JsonNode send(String method, String path, String body) {
		return send(method, path, body, rootToken);
	}

	private JsonNode send(String method, String path, String body, String token) {
		Response response = exchange(method, path, body, token);
		if (response.status() >= 300) {
			throw new IllegalStateException(method + " " + path + " -> " + response.status() + " " + response.body());
		}
		return response.body();
	}

	private Response exchange(String method, String path, String body, String token) {
		HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(address() + "/v1/" + path))
				.timeout(EXCHANGE_TIMEOUT).method(method,
						body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
		if (token != null) {
			request.header("X-Vault-Token", token);
		}
		try {
			HttpResponse<String> response = BoundedHttp.send(http, request.build(),
					HttpResponse.BodyHandlers.ofString(), EXCHANGE_TIMEOUT);
			JsonNode parsed = response.body() == null || response.body().isBlank()
					? json.createObjectNode()
					: json.readTree(response.body());
			return new Response(response.statusCode(), parsed);
		} catch (IOException e) {
			throw new IllegalStateException(method + " " + path + " failed", e);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			throw new IllegalStateException(e);
		}
	}
}
