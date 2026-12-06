package io.sessionlayer.controlplane.ca.backend.azure;

import io.sessionlayer.controlplane.support.TestImages;
import java.io.ByteArrayInputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.utility.DockerImageName;

/**
 * A Lowkey Vault container: real P-256 keys and real ES256 signatures over the
 * Key Vault REST protocol, behind the same bearer challenge Key Vault sends.
 *
 * <p>
 * The vault is {@code https://lowkey.localhost:<port>}, and its challenge names
 * the resource {@code https://<resource host>}. The SDK sends a token only to a
 * vault whose host is a subdomain of the challenge's resource, as
 * {@code myvault.vault.azure.net} is of {@code vault.azure.net}. With the
 * resource host {@code localhost}, the production client accepts the challenge
 * with its verification on; any other resource host is a vault that asks for a
 * token meant for someone else.
 *
 * <p>
 * Where Lowkey differs from Key Vault, and the tests account for it: it accepts
 * any bearer token, so a token's validity is not checked here; a disabled key
 * answers a read with 404 and a sign with 500, where Key Vault answers 403 to
 * both ({@code KeyVaultSdkContractTest} covers the 403); and its TLS
 * certificate is self-signed, published on its plain-HTTP metadata port.
 */
final class LowkeyVault implements AutoCloseable {

	static final String VAULT_HOST = "lowkey.localhost";

	private static final int HTTPS_PORT = 8443;
	private static final int METADATA_PORT = 8080;

	private final GenericContainer<?> container;

	@SuppressWarnings("resource")
	LowkeyVault(String resourceHost) {
		this.container = new GenericContainer<>(DockerImageName.parse(TestImages.LOWKEY_VAULT))
				// RELAXED_PORTS: the vault answers on whatever port Docker maps it to.
				// DEBUG_REQUEST_LOG: it logs every request's method and path, for requests().
				.withEnv("LOWKEY_ARGS",
						"--LOWKEY_VAULT_RELAXED_PORTS=true --LOWKEY_VAULT_NAMES=lowkey --LOWKEY_DEBUG_REQUEST_LOG=true"
								+ " --LOWKEY_AUTH_RESOURCE=" + resourceHost)
				.withExposedPorts(HTTPS_PORT, METADATA_PORT)
				.waitingFor(Wait.forHttp("/metadata/default-cert/password").forPort(METADATA_PORT));
	}

	GenericContainer<?> container() {
		return container;
	}

	String vaultUri() {
		return "https://" + VAULT_HOST + ":" + container.getMappedPort(HTTPS_PORT);
	}

	/**
	 * The address {@link #VAULT_HOST} must resolve to for the mapped port to reach
	 * this container.
	 */
	String address() throws Exception {
		return InetAddress.getByName(container.getHost()).getHostAddress();
	}

	/**
	 * Every request the vault has received, as {@code METHOD /path?query}, oldest
	 * first.
	 */
	List<String> requests() {
		List<String> requests = new ArrayList<>();
		for (String line : container.getLogs().split("\n")) {
			int at = line.indexOf("Before request [");
			if (at >= 0) {
				String request = line.substring(at + "Before request [".length());
				requests.add(request.substring(0, request.indexOf(',')));
			}
		}
		return requests;
	}

	/**
	 * Freezes the vault: connections are accepted by the kernel and never answered.
	 */
	void pause() {
		container.getDockerClient().pauseContainerCmd(container.getContainerId()).exec();
	}

	void unpause() {
		container.getDockerClient().unpauseContainerCmd(container.getContainerId()).exec();
	}

	/**
	 * A PKCS#12 trust store holding only the emulator's certificate, written to
	 * {@code dir}. Every Lowkey container serves the same built-in certificate.
	 */
	Trust trust(Path dir) throws Exception {
		String metadata = "http://" + container.getHost() + ":" + container.getMappedPort(METADATA_PORT)
				+ "/metadata/default-cert/";
		try (HttpClient http = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).build()) {
			char[] password = get(http, metadata + "password").trim().toCharArray();
			byte[] p12 = http.send(request(metadata + "lowkey-vault.p12"), HttpResponse.BodyHandlers.ofByteArray())
					.body();
			KeyStore served = KeyStore.getInstance("PKCS12");
			served.load(new ByteArrayInputStream(p12), password);
			String trustPassword = UUID.randomUUID().toString();
			KeyStore trust = KeyStore.getInstance("PKCS12");
			trust.load(null, null);
			for (String alias : Collections.list(served.aliases())) {
				Certificate certificate = served.getCertificate(alias);
				if (certificate != null) {
					trust.setCertificateEntry("lowkey-" + alias, certificate);
				}
			}
			if (trust.size() == 0) {
				throw new IllegalStateException("Lowkey Vault published no certificate");
			}
			Path path = dir.resolve("lowkey-trust.p12");
			try (OutputStream out = Files.newOutputStream(path)) {
				trust.store(out, trustPassword.toCharArray());
			}
			return new Trust(path, trustPassword);
		}
	}

	@Override
	public void close() {
		container.stop();
	}

	private static String get(HttpClient http, String url) throws Exception {
		return http.send(request(url), HttpResponse.BodyHandlers.ofString()).body();
	}

	private static HttpRequest request(String url) {
		return HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(30)).build();
	}

	record Trust(Path path, String password) {
	}
}
