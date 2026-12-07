package io.sessionlayer.controlplane.support;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import io.sessionlayer.controlplane.ca.backend.vault.VaultTestTls;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * The address the Control Plane is given for Vault in the integration tests: a
 * TLS-terminating forwarder in front of the dev server, which serves plain
 * HTTP. It records every request the Control Plane makes (so a test can prove
 * which endpoints are - and are not - ever called) and can stop answering, to
 * stand in for a Vault that hangs or drops connections.
 *
 * <p>
 * Its certificate is generated at run time and handed to the Control Plane as
 * {@code sessionlayer.ca.vault.tls.ca-file}, so the backend runs over HTTPS
 * with a configured CA bundle exactly as in production.
 */
public final class RecordingVaultProxy implements AutoCloseable {

	public enum Mode {
		FORWARD, HANG, DROP
	}

	public record Call(String method, String path) {
	}

	private static final List<String> FORWARDED_HEADERS = List.of("X-Vault-Token", "X-Vault-Namespace",
			"X-Vault-Request", "Content-Type", "Accept");

	/**
	 * The whole of one forwarded call. The Control Plane gives up on its own
	 * timeout long before; this only keeps an upstream that never finishes from
	 * holding a handler thread and a connection for good.
	 */
	private static final Duration FORWARD_TIMEOUT = Duration.ofSeconds(30);

	private final String upstream;
	private final HttpsServer server;
	private final ExecutorService executor = Executors.newCachedThreadPool();
	private final HttpClient http = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY)
			.connectTimeout(Duration.ofSeconds(10)).build();
	private final Path caFile;
	private final List<Call> calls = new CopyOnWriteArrayList<>();
	private volatile Mode mode = Mode.FORWARD;

	public RecordingVaultProxy(String upstream, Path tempDirectory) {
		this.upstream = upstream;
		VaultTestTls.Identity identity = VaultTestTls.forLoopback();
		this.caFile = identity.writePem(tempDirectory);
		try {
			server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
		} catch (IOException e) {
			throw new UncheckedIOException(e);
		}
		server.setHttpsConfigurator(new HttpsConfigurator(identity.serverContext()));
		server.setExecutor(executor);
		server.createContext("/", this::handle);
		server.start();
	}

	public String address() {
		return "https://127.0.0.1:" + server.getAddress().getPort();
	}

	public Path caFile() {
		return caFile;
	}

	public void mode(Mode mode) {
		this.mode = mode;
	}

	/** Every request since construction, in arrival order. */
	public List<Call> calls() {
		return List.copyOf(calls);
	}

	private void handle(HttpExchange exchange) throws IOException {
		calls.add(new Call(exchange.getRequestMethod(), exchange.getRequestURI().getRawPath()));
		byte[] body = exchange.getRequestBody().readAllBytes();
		switch (mode) {
			case HANG -> {
				try {
					Thread.sleep(Duration.ofSeconds(60));
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
				exchange.close();
				return;
			}
			case DROP -> {
				exchange.close();
				return;
			}
			default -> {
				// forward below
			}
		}
		HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(upstream + exchange.getRequestURI()))
				.timeout(FORWARD_TIMEOUT).method(exchange.getRequestMethod(),
						body.length == 0
								? HttpRequest.BodyPublishers.noBody()
								: HttpRequest.BodyPublishers.ofByteArray(body));
		for (String header : FORWARDED_HEADERS) {
			String value = exchange.getRequestHeaders().getFirst(header);
			if (value != null) {
				request.header(header, value);
			}
		}
		HttpResponse<byte[]> response;
		try {
			response = BoundedHttp.send(http, request.build(), HttpResponse.BodyHandlers.ofByteArray(),
					FORWARD_TIMEOUT);
		} catch (InterruptedException e) {
			Thread.currentThread().interrupt();
			exchange.close();
			return;
		}
		response.headers().firstValue("Content-Type")
				.ifPresent(type -> exchange.getResponseHeaders().add("Content-Type", type));
		byte[] answer = response.body();
		exchange.sendResponseHeaders(response.statusCode(), answer.length == 0 ? -1 : answer.length);
		if (answer.length > 0) {
			exchange.getResponseBody().write(answer);
		}
		exchange.close();
	}

	@Override
	public void close() {
		server.stop(0);
		executor.shutdownNow();
		http.close();
	}
}
