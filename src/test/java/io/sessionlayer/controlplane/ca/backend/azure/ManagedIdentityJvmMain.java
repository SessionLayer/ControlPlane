package io.sessionlayer.controlplane.ca.backend.azure;

import static java.nio.charset.StandardCharsets.UTF_8;

import com.azure.core.credential.AccessToken;
import com.azure.core.credential.TokenCredential;
import com.azure.core.exception.HttpResponseException;
import com.azure.security.keyvault.keys.KeyClientBuilder;
import io.sessionlayer.controlplane.ca.CaKeyProvisioner;
import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.CertificateRequest;
import io.sessionlayer.controlplane.ca.OpenSshCertificate;
import io.sessionlayer.controlplane.ca.RawSignerCertSigner;
import io.sessionlayer.controlplane.ca.backend.CaSigningFailedException;
import io.sessionlayer.controlplane.ca.cert.CertificateProfiles;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.KeyFactory;
import java.security.interfaces.ECPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import reactor.core.publisher.Mono;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * The JVM the production {@link AzureKeyVaultSignerFactory} runs in for
 * {@link AzureKeyVaultLowkeyIT}, started by {@link ManagedIdentityJvm}.
 *
 * <p>
 * It exists because of the managed-identity credential. msal4j finds its token
 * endpoint only in the process environment ({@code IDENTITY_ENDPOINT} and
 * {@code IDENTITY_HEADER}, read with {@code System.getenv}), and the emulator's
 * port is known only once the test has started it. A JVM started after the
 * emulator can be given that environment; the test's own JVM cannot. So this
 * JVM builds the factory exactly as the Control Plane does, from
 * {@link AzureKeyVaultProperties} with {@code credential=MANAGED_IDENTITY}, and
 * the factory takes its tokens from the emulator through the real credential.
 *
 * <p>
 * It reads one command per line on stdin, fields separated by tabs, and answers
 * each with one line on stdout that starts with {@link #REPLY}. Binary values
 * travel as base64. A command that throws answers
 * {@code err <exception chain> <retryable> <http status> <message>}.
 *
 * <p>
 * The {@code admin-*} commands set up fixtures: they create and disable keys
 * with a plain HTTP client, because the Control Plane has no such path. They
 * run here rather than in the test's JVM because only this JVM resolves the
 * vault's host name (see {@link ManagedIdentityJvm}).
 */
public final class ManagedIdentityJvmMain {

	static final String REPLY = "kv-reply\t";

	private static final String API_VERSION = "7.4";
	private static final JsonMapper JSON = JsonMapper.builder().build();

	private final Map<String, AzureKeyVaultSignerFactory> factories = new HashMap<>();
	private final HttpClient admin = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY)
			.connectTimeout(Duration.ofSeconds(10)).build();

	private ManagedIdentityJvmMain() {
	}

	public static void main(String[] args) throws Exception {
		ManagedIdentityJvmMain jvm = new ManagedIdentityJvmMain();
		PrintStream out = System.out;
		BufferedReader in = new BufferedReader(new InputStreamReader(System.in, UTF_8));
		String line;
		while ((line = in.readLine()) != null) {
			String reply;
			try {
				reply = "ok" + jvm.handle(line.split("\t", -1));
			} catch (Throwable failure) {
				reply = describe(failure);
			}
			out.println(REPLY + reply);
			out.flush();
		}
	}

	private String handle(String[] f) throws Exception {
		return switch (f[0]) {
			case "factory" -> factory(f[1], f[2], Duration.parse(f[3]));
			case "adopt" -> adopt(factories.get(f[1]), f[2]);
			case "sign-digest" -> signDigest(factories.get(f[1]), f[2], f[3], f[4]);
			case "sign-cert" -> signCertificate(factories.get(f[1]), f[2], f[3], f[4], f[5]);
			case "unverified-get" -> unverifiedGet(f[1], f[2], f[3]);
			case "admin-create" -> adminCreate(f[1], f[2]);
			case "admin-enable" -> adminEnable(f[1], Boolean.parseBoolean(f[2]));
			case "admin-jwk" -> adminJwk(f[1]);
			default -> throw new IllegalArgumentException("unknown command " + f[0]);
		};
	}

	/** The factory exactly as the Spring context builds it. */
	private String factory(String name, String vaultUri, Duration timeout) {
		AzureKeyVaultProperties properties = new AzureKeyVaultProperties();
		properties.setEnabled(true);
		properties.setVaultUri(vaultUri);
		properties.setCredential(AzureKeyVaultProperties.Credential.MANAGED_IDENTITY);
		properties.setTimeout(timeout);
		properties.validate();
		factories.put(name, new AzureKeyVaultSignerFactory(properties));
		return "";
	}

	/** Adoption, as {@code CaRotationService} provisions an incoming CA. */
	private static String adopt(AzureKeyVaultSignerFactory factory, String keyReference) {
		CaKeyProvisioner.Provisioned provisioned = new AzureKeyVaultCaProvisioner(factory).provision(
				new CaKeyProvisioner.Request("session", "lowkey-session-ca", "incoming", keyReference, "ecdsa-p256"));
		return "\t" + provisioned.config().keyReference() + "\t" + b64(provisioned.material().publicKey());
	}

	private static String signDigest(AzureKeyVaultSignerFactory factory, String keyReference, String pinnedSpki,
			String digest) throws Exception {
		KeyVaultSigner signer = factory.signerFor(KeyVaultKeyReference.parse(keyReference, factory.vaultUri()),
				publicKey(pinnedSpki));
		return "\t" + b64(signer.signDigestP1363(Base64.getDecoder().decode(digest)));
	}

	/**
	 * Composed as {@code CaSignerService} composes an {@code azure_keyvault}
	 * signer.
	 */
	private static String signCertificate(AzureKeyVaultSignerFactory factory, String keyReference, String pinnedSpki,
			String subjectBlob, String principal) throws Exception {
		KeyVaultSigner signer = factory.signerFor(KeyVaultKeyReference.parse(keyReference, factory.vaultUri()),
				publicKey(pinnedSpki));
		RawSignerCertSigner certSigner = new RawSignerCertSigner(
				new AzureKeyVaultCaBackend(CaKeyType.ECDSA_NISTP256, signer));
		ECPublicKey subject = SshEcdsaPublicKeys.parse(Base64.getDecoder().decode(subjectBlob));
		OpenSshCertificate certificate = certSigner
				.signCertificate(new CertificateRequest(subject, CertificateProfiles.innerLegSessionCert("sess-lowkey",
						"alice@corp", principal, null, Set.of("shell"), 1L, Instant.now())));
		return "\t" + certificate.certificateLine();
	}

	/**
	 * A key read by a client built the way the production factory must never build
	 * one: with challenge-resource verification off. It records the scopes it is
	 * asked for instead of fetching a token, so the test can see which resource the
	 * vault's challenge would have obtained a token for.
	 */
	private static String unverifiedGet(String vaultUri, String name, String version) {
		List<String> scopes = new CopyOnWriteArrayList<>();
		TokenCredential recording = request -> {
			scopes.addAll(request.getScopes());
			return Mono.just(new AccessToken("recorded-not-issued", OffsetDateTime.now().plusHours(1)));
		};
		new KeyClientBuilder().vaultUrl(vaultUri).credential(recording).disableChallengeResourceVerification()
				.buildClient().getKey(name, version);
		return "\t" + String.join(" ", scopes);
	}

	private String adminCreate(String vaultUri, String name) throws Exception {
		JsonNode created = adminCall("POST", vaultUri + "/keys/" + name + "/create",
				"{\"kty\":\"EC\",\"crv\":\"P-256\",\"key_ops\":[\"sign\",\"verify\"]}");
		return "\t" + created.path("key").path("kid").asString();
	}

	private String adminEnable(String kid, boolean enabled) throws Exception {
		adminCall("PATCH", kid, "{\"attributes\":{\"enabled\":" + enabled + "}}");
		return "";
	}

	/**
	 * The key's public half straight from the vault's JSON, for the test to check
	 * against.
	 */
	private String adminJwk(String kid) throws Exception {
		JsonNode key = adminCall("GET", kid, null).path("key");
		return "\t" + key.path("x").asString() + "\t" + key.path("y").asString();
	}

	private JsonNode adminCall(String method, String url, String body) throws Exception {
		// Lowkey Vault accepts any bearer token: this one is fixture setup, not the
		// credential under test.
		HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(url + "?api-version=" + API_VERSION))
				.timeout(Duration.ofSeconds(30)).header("Authorization", "Bearer fixture-admin")
				.header("Content-Type", "application/json");
		request.method(method,
				body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
		HttpResponse<String> response = admin.send(request.build(), HttpResponse.BodyHandlers.ofString());
		if (response.statusCode() / 100 != 2) {
			throw new IllegalStateException(
					"fixture " + method + " " + url + " answered " + response.statusCode() + ": " + response.body());
		}
		return JSON.readTree(response.body());
	}

	private static ECPublicKey publicKey(String spki) throws Exception {
		return (ECPublicKey) KeyFactory.getInstance("EC")
				.generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(spki)));
	}

	private static String b64(byte[] bytes) {
		return Base64.getEncoder().encodeToString(bytes);
	}

	private static String describe(Throwable failure) {
		List<String> chain = new ArrayList<>();
		String retryable = "-";
		String status = "-";
		for (Throwable t = failure; t != null && chain.size() < 10; t = t.getCause()) {
			chain.add(t.getClass().getSimpleName());
			if (t instanceof CaSigningFailedException signing && "-".equals(retryable)) {
				retryable = Boolean.toString(signing.retryable());
			}
			if (t instanceof HttpResponseException http && http.getResponse() != null && "-".equals(status)) {
				status = Integer.toString(http.getResponse().getStatusCode());
			}
		}
		String message = String.valueOf(failure.getMessage()).replaceAll("[\\t\\r\\n]+", " ");
		return "err\t" + String.join(">", chain) + "\t" + retryable + "\t" + status + "\t"
				+ message.substring(0, Math.min(message.length(), 600));
	}
}
