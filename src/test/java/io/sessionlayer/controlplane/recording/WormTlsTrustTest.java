package io.sessionlayer.controlplane.recording;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import io.sessionlayer.controlplane.ca.backend.vault.VaultTestTls;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A WORM store behind a private CA, reached through the S3 client the Control
 * Plane builds for it: {@code sessionlayer.recording.worm.tls.ca-file} is what
 * makes the store's certificate trusted, and only for that client.
 */
class WormTlsTrustTest {

	@TempDir
	Path temp;

	private HttpsServer server;

	private final AtomicInteger requests = new AtomicInteger();

	@AfterEach
	void stop() {
		if (server != null) {
			server.stop(0);
		}
	}

	@Test
	void aStoreBehindAPrivateCaIsReachedWithItsBundle() throws IOException {
		VaultTestTls.Identity identity = VaultTestTls.forLoopback();
		WormObjectStore store = store(start(identity.serverContext()), identity.writePem(temp).toString());
		try {
			store.probe().block(Duration.ofSeconds(30));
		} finally {
			store.close();
		}
		assertThat(requests).hasValue(1);
	}

	@Test
	void withoutTheBundleTheStoreIsNotTrusted() throws IOException {
		VaultTestTls.Identity identity = VaultTestTls.forLoopback();
		WormObjectStore store = store(start(identity.serverContext()), null);
		try {
			assertThatThrownBy(() -> store.probe().block(Duration.ofSeconds(30)))
					.satisfies(e -> assertThat(causes(e)).anyMatch(SSLHandshakeException.class::isInstance));
		} finally {
			store.close();
		}
		assertThat(requests).hasValue(0);
	}

	@Test
	void aBundleThatDidNotIssueTheStoresCertificateIsNotTrusted() throws IOException {
		VaultTestTls.Identity served = VaultTestTls.forLoopback();
		VaultTestTls.Identity other = VaultTestTls.forLoopback();
		WormObjectStore store = store(start(served.serverContext()), other.writePem(temp).toString());
		try {
			assertThatThrownBy(() -> store.probe().block(Duration.ofSeconds(30)))
					.satisfies(e -> assertThat(causes(e)).anyMatch(SSLHandshakeException.class::isInstance));
		} finally {
			store.close();
		}
		assertThat(requests).hasValue(0);
	}

	@Test
	void aBundleWithAnHttpEndpointIsRefused() {
		Path bundle = VaultTestTls.forLoopback().writePem(temp);
		assertThatThrownBy(() -> store("http://localhost:8333", bundle.toString()))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("uses http");
	}

	@Test
	void aBundleWithNoCertificateIsRefused() throws IOException {
		Path empty = Files.writeString(temp.resolve("empty.pem"), "");
		assertThatThrownBy(() -> store("https://localhost:8443", empty.toString()))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("contains no PEM certificate");
	}

	/** The exception, its causes, and what was suppressed along the way. */
	private static Stream<Throwable> causes(Throwable failure) {
		return Stream.iterate(failure, Objects::nonNull, Throwable::getCause)
				.flatMap(t -> Stream.concat(Stream.of(t), Arrays.stream(t.getSuppressed())));
	}

	private String start(SSLContext context) throws IOException {
		server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
		server.setHttpsConfigurator(new HttpsConfigurator(context));
		server.createContext("/", exchange -> {
			requests.incrementAndGet();
			exchange.sendResponseHeaders(200, -1);
			exchange.close();
		});
		server.start();
		// 127.0.0.1, not localhost: a refused ::1 would hide the handshake failure.
		return "https://127.0.0.1:" + server.getAddress().getPort();
	}

	private static WormObjectStore store(String endpoint, String caFile) {
		WormProperties properties = new WormProperties();
		properties.setEndpoint(endpoint);
		properties.setAccessKey("test-access-key");
		properties.setSecretKey("test-secret-key");
		properties.setPathStyleAccess(true);
		properties.getTls().setCaFile(caFile);
		return new WormObjectStore(properties);
	}
}
