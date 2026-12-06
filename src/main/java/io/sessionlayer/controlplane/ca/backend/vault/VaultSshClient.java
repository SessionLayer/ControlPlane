package io.sessionlayer.controlplane.ca.backend.vault;

import io.sessionlayer.controlplane.ca.backend.vault.VaultSshException.Kind;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.TrustManagerFactory;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * {@link VaultSshEngine} over the Vault HTTP API, with the JDK HTTP client. The
 * same client talks to HashiCorp Vault and to OpenBao: the SSH engine API the
 * Control Plane uses is common to both.
 *
 * <p>
 * Transport choices, each deliberate:
 * <ul>
 * <li><b>No proxy.</b> The JDK client otherwise consults the JVM-wide default
 * proxy selector ({@code https.proxyHost} and friends), which would route the
 * Vault token through whatever proxy the environment names.</li>
 * <li><b>No redirects.</b> A redirect would re-send {@code X-Vault-Token} to
 * whichever host the response named. A standby that redirects instead of
 * forwarding is reported as such; point the address at the active node or a
 * load balancer.</li>
 * <li><b>Its own trust.</b> The configured CA bundle, or a fresh copy of the
 * JDK's default trust - never {@code SSLContext.getDefault()}, which any code
 * in the process can replace. Endpoint identification is pinned to
 * {@code HTTPS} on the client itself, so the JDK's process-wide switch that
 * disables hostname verification has no effect here.</li>
 * <li><b>A bound on the whole exchange.</b> The request timeout stops once
 * response headers arrive, so each call also waits at most
 * {@code sessionlayer.ca.vault.timeout} for the complete body, which is capped
 * at 64 KiB.</li>
 * </ul>
 */
public final class VaultSshClient implements VaultSshEngine, AutoCloseable {

	private static final int MAX_RESPONSE_BYTES = 64 * 1024;
	private static final int MAX_ERROR_TEXT = 300;
	private static final int MIN_REDACTED_LENGTH = 4;

	private final URI address;
	private final String namespace;
	private final Duration timeout;
	private final HttpClient http;
	private final ObjectMapper json;
	private final VaultSshCredentials credentials;

	VaultSshClient(URI address, String namespace, Duration timeout, HttpClient http, ObjectMapper json,
			VaultSshCredentials credentials) {
		this.address = address;
		this.namespace = namespace;
		this.timeout = timeout;
		this.http = http;
		this.json = json;
		this.credentials = credentials;
	}

	/** Builds a client from validated properties; does no network I/O. */
	public static VaultSshClient create(VaultSshProperties properties, ObjectMapper json, Clock clock) {
		properties.validate();
		HttpClient.Builder builder = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY)
				.followRedirects(HttpClient.Redirect.NEVER).version(HttpClient.Version.HTTP_1_1)
				.connectTimeout(properties.getTimeout());
		URI address = properties.normalizedAddress();
		if ("https".equals(address.getScheme())) {
			builder.sslContext(sslContext(properties.getTls().getCaFile())).sslParameters(sslParameters());
		}
		return new VaultSshClient(address, properties.normalizedNamespace(), properties.getTimeout(), builder.build(),
				json, VaultSshCredentials.from(properties.getAuth(), clock));
	}

	@Override
	public String caPublicKeyLine(String mount) {
		return requiredText(authenticated("GET", mount + "/config/ca", null).path("data"), "public_key",
				"GET /v1/" + mount + "/config/ca");
	}

	@Override
	public Issuer readIssuer(String mount, String issuerRef) {
		if (!VaultSshProperties.PATH_SEGMENT.matcher(issuerRef).matches()) {
			throw new VaultSshException(Kind.MALFORMED_RESPONSE, 200,
					"the role names an issuer reference that is not a single path segment");
		}
		String path = mount + "/issuer/" + issuerRef;
		JsonNode data = authenticated("GET", path, null).path("data");
		return new Issuer(requiredText(data, "issuer_id", "GET /v1/" + path),
				requiredText(data, "public_key", "GET /v1/" + path));
	}

	@Override
	public VaultSshRole readRole(String mount, String role) {
		String path = mount + "/roles/" + role;
		JsonNode data = authenticated("GET", path, null).path("data");
		if (!data.isObject()) {
			throw new VaultSshException(Kind.MALFORMED_RESPONSE, 200, "GET /v1/" + path + " returned no role data");
		}
		return new VaultSshRole(data.path("key_type").asString(""), data.path("allow_user_certificates").asBoolean(),
				data.path("allow_host_certificates").asBoolean(), data.path("allow_user_key_ids").asBoolean(),
				seconds(data.path("not_before_duration"), "not_before_duration", path),
				seconds(data.path("max_ttl"), "max_ttl", path), stringMap(data.path("default_extensions")),
				stringMap(data.path("default_critical_options")),
				data.path("issuer_ref").isString() ? data.path("issuer_ref").asString() : null,
				data.path("key_id_format").asString(""));
	}

	@Override
	public SignedCertificate sign(String mount, String role, String publicKeyOpenSshLine, SignRequest request) {
		ObjectNode body = json.createObjectNode();
		body.put("public_key", publicKeyOpenSshLine);
		body.put("cert_type", request.certType().name().toLowerCase(java.util.Locale.ROOT));
		body.put("key_id", request.keyId());
		body.put("valid_principals", String.join(",", request.validPrincipals()));
		body.put("ttl", request.ttlSeconds());
		ObjectNode extensions = body.putObject("extensions");
		request.extensions().stream().sorted().forEach(name -> extensions.put(name, ""));
		ObjectNode criticalOptions = body.putObject("critical_options");
		request.criticalOptions().forEach(criticalOptions::put);
		String path = mount + "/sign/" + role;
		return new SignedCertificate(
				requiredText(authenticated("POST", path, body).path("data"), "signed_key", "POST /v1/" + path));
	}

	@Override
	public void close() {
		http.close();
	}

	private JsonNode authenticated(String method, String path, ObjectNode body) {
		String token = credentials.token(this::login);
		try {
			return exchange(method, path, body, token);
		} catch (VaultSshException denied) {
			if (denied.kind() != Kind.PERMISSION_DENIED || !credentials.refreshAfterDenied(token)) {
				throw denied;
			}
			return exchange(method, path, body, credentials.token(this::login));
		}
	}

	private JsonNode login(String mount, ObjectNode body) {
		return exchange("POST", "auth/" + mount + "/login", body, null);
	}

	private JsonNode exchange(String method, String path, ObjectNode body, String token) {
		String operation = method + " /v1/" + path;
		HttpRequest built;
		try {
			built = request(method, path, body, token);
		} catch (IllegalArgumentException refused) {
			// The JDK quotes a refused header value in its message, and the value here can
			// be the token: the failure is reported without the exception, never chained.
			throw new VaultSshException(Kind.CREDENTIALS_UNAVAILABLE, -1,
					operation + " could not be sent: a credential or header holds characters a header cannot carry");
		}
		HttpResponse<byte[]> response = send(built, operation);
		int status = response.statusCode();
		if (status >= 200 && status < 300) {
			return parse(response.body(), operation, status);
		}
		throw failure(status, response.body(), operation);
	}

	private HttpRequest request(String method, String path, ObjectNode body, String token) {
		if (token != null && !VaultSshCredentials.wellFormed(token)) {
			throw new IllegalArgumentException("malformed credential");
		}
		HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(address + "/v1/" + path)).timeout(timeout)
				.header("Accept", "application/json").header("X-Vault-Request", "true");
		if (token != null) {
			request.header("X-Vault-Token", token);
		}
		if (namespace != null) {
			request.header("X-Vault-Namespace", namespace);
		}
		if (body == null) {
			request.GET();
		} else {
			request.header("Content-Type", "application/json")
					.POST(HttpRequest.BodyPublishers.ofByteArray(json.writeValueAsBytes(body)));
		}
		return request.build();
	}

	private HttpResponse<byte[]> send(HttpRequest request, String operation) {
		CompletableFuture<HttpResponse<byte[]>> pending = http.sendAsync(request,
				HttpResponse.BodyHandlers.limiting(HttpResponse.BodyHandlers.ofByteArray(), MAX_RESPONSE_BYTES));
		try {
			return pending.get(timeout.toNanos(), TimeUnit.NANOSECONDS);
		} catch (TimeoutException e) {
			pending.cancel(true);
			throw new VaultSshException(Kind.TIMEOUT, -1, operation + " did not complete within " + timeout);
		} catch (InterruptedException e) {
			pending.cancel(true);
			Thread.currentThread().interrupt();
			throw new VaultSshException(Kind.UNREACHABLE, -1, operation + " was interrupted");
		} catch (ExecutionException e) {
			throw transportFailure(e.getCause(), operation);
		}
	}

	private static VaultSshException transportFailure(Throwable cause, String operation) {
		if (cause instanceof HttpTimeoutException) {
			return new VaultSshException(Kind.TIMEOUT, -1, operation + " timed out", cause);
		}
		for (Throwable t = cause; t != null; t = t.getCause()) {
			if (t instanceof SSLException) {
				return new VaultSshException(Kind.TLS, -1,
						operation + " failed the TLS handshake: check that"
								+ " sessionlayer.ca.vault.tls.ca-file trusts the server's certificate and that the"
								+ " certificate names the host in sessionlayer.ca.vault.address",
						cause);
			}
		}
		if (cause instanceof IOException io && io.getMessage() != null
				&& io.getMessage().startsWith("body exceeds capacity")) {
			return new VaultSshException(Kind.MALFORMED_RESPONSE, -1,
					operation + " returned a response larger than " + MAX_RESPONSE_BYTES + " bytes", cause);
		}
		return new VaultSshException(Kind.UNREACHABLE, -1, operation + " could not reach Vault ("
				+ (cause == null ? "unknown" : cause.getClass().getSimpleName()) + ")", cause);
	}

	private JsonNode parse(byte[] body, String operation, int status) {
		if (body == null || body.length == 0) {
			throw new VaultSshException(Kind.MALFORMED_RESPONSE, status, operation + " returned an empty body");
		}
		try {
			return json.readTree(body);
		} catch (JacksonException e) {
			throw new VaultSshException(Kind.MALFORMED_RESPONSE, status, operation + " returned a body that is not"
					+ " JSON - is sessionlayer.ca.vault.address a Vault server?");
		}
	}

	private VaultSshException failure(int status, byte[] body, String operation) {
		Kind kind;
		if (status >= 300 && status < 400) {
			kind = Kind.REDIRECTED;
		} else if (status == 401 || status == 403) {
			kind = Kind.PERMISSION_DENIED;
		} else if (status == 503) {
			kind = Kind.UNAVAILABLE;
		} else if (status >= 400 && status < 500) {
			kind = Kind.REJECTED;
		} else {
			kind = Kind.SERVER_ERROR;
		}
		String detail = kind == Kind.REDIRECTED
				? "redirects are not followed; point sessionlayer.ca.vault.address at the active node or a load"
						+ " balancer"
				: errorText(body);
		return new VaultSshException(kind, status, operation + " returned HTTP " + status + ": " + detail);
	}

	/**
	 * Vault's {@code errors} array, made safe to keep: control characters become
	 * spaces, the length is capped, and every credential this process holds is
	 * removed. A body that is not Vault's error shape is not quoted at all.
	 */
	private String errorText(byte[] body) {
		JsonNode errors;
		try {
			errors = body == null || body.length == 0 ? null : json.readTree(body).path("errors");
		} catch (JacksonException e) {
			errors = null;
		}
		if (errors == null || !errors.isArray() || errors.isEmpty()) {
			return "no error detail";
		}
		List<String> parts = new ArrayList<>();
		for (JsonNode error : errors) {
			parts.add(error.isString() ? error.asString() : error.toString());
		}
		String text = String.join("; ", parts).replaceAll("\\p{Cntrl}+", " ").strip();
		for (String secret : credentials.secrets()) {
			if (secret != null && secret.length() >= MIN_REDACTED_LENGTH) {
				text = text.replace(secret, "[redacted]");
			}
		}
		return text.length() > MAX_ERROR_TEXT ? text.substring(0, MAX_ERROR_TEXT) + "..." : text;
	}

	private static String requiredText(JsonNode data, String field, String operation) {
		JsonNode value = data.path(field);
		if (!value.isString() || value.asString().isBlank()) {
			throw new VaultSshException(Kind.MALFORMED_RESPONSE, 200, operation + " returned no " + field);
		}
		return value.asString();
	}

	private static Map<String, String> stringMap(JsonNode node) {
		if (!node.isObject()) {
			return Map.of();
		}
		Map<String, String> out = new java.util.TreeMap<>();
		for (Map.Entry<String, JsonNode> entry : node.properties()) {
			out.put(entry.getKey(), entry.getValue().isString() ? entry.getValue().asString() : "");
		}
		return out;
	}

	/**
	 * A role duration as Vault reports it: whole seconds in current Vault and
	 * OpenBao, a Go duration string ({@code "2m0s"}) in some older servers.
	 */
	static Duration seconds(JsonNode node, String field, String path) {
		if (node.isMissingNode() || node.isNull()) {
			return Duration.ZERO;
		}
		if (node.isIntegralNumber()) {
			return Duration.ofSeconds(node.asLong());
		}
		if (node.isString()) {
			Duration parsed = goDuration(node.asString().trim());
			if (parsed != null) {
				return parsed;
			}
		}
		throw new VaultSshException(Kind.MALFORMED_RESPONSE, 200,
				"GET /v1/" + path + " reported " + field + " in a form that is not a duration");
	}

	private static Duration goDuration(String text) {
		if (text.isEmpty()) {
			return Duration.ZERO;
		}
		if (text.chars().allMatch(Character::isDigit)) {
			return Duration.ofSeconds(Long.parseLong(text));
		}
		java.util.regex.Matcher matcher = java.util.regex.Pattern.compile("(\\d+)(h|m|s)").matcher(text);
		long total = 0;
		int end = 0;
		while (matcher.find()) {
			if (matcher.start() != end) {
				return null;
			}
			long value = Long.parseLong(matcher.group(1));
			total += switch (matcher.group(2)) {
				case "h" -> value * 3600;
				case "m" -> value * 60;
				default -> value;
			};
			end = matcher.end();
		}
		return end == text.length() ? Duration.ofSeconds(total) : null;
	}

	private static SSLContext sslContext(String caFile) {
		try {
			TrustManagerFactory trust = TrustManagerFactory.getInstance("PKIX");
			if (caFile == null || caFile.isBlank()) {
				trust.init((KeyStore) null);
			} else {
				trust.init(trustStore(Path.of(caFile.trim())));
			}
			SSLContext context = SSLContext.getInstance("TLS");
			context.init(null, trust.getTrustManagers(), null);
			return context;
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException("could not build the TLS context for sessionlayer.ca.vault.address", e);
		}
	}

	private static KeyStore trustStore(Path caFile) throws GeneralSecurityException {
		Collection<? extends Certificate> certificates;
		try (InputStream in = Files.newInputStream(caFile)) {
			certificates = CertificateFactory.getInstance("X.509").generateCertificates(in);
		} catch (IOException e) {
			throw new IllegalStateException("sessionlayer.ca.vault.tls.ca-file (" + caFile + ") could not be read ("
					+ e.getClass().getSimpleName() + ")", e);
		}
		if (certificates.isEmpty()) {
			throw new IllegalStateException(
					"sessionlayer.ca.vault.tls.ca-file (" + caFile + ") contains no PEM certificate");
		}
		KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
		try {
			store.load(null, null);
		} catch (IOException e) {
			throw new IllegalStateException("could not initialise an empty trust store", e);
		}
		int index = 0;
		for (Certificate certificate : certificates) {
			store.setCertificateEntry("vault-ca-" + index++, certificate);
		}
		return store;
	}

	private static SSLParameters sslParameters() {
		SSLParameters parameters = new SSLParameters();
		parameters.setEndpointIdentificationAlgorithm("HTTPS");
		parameters.setProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
		return parameters;
	}
}
