package io.sessionlayer.controlplane.ca.backend.vault;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import javax.net.ssl.SSLContext;

/**
 * A scripted HTTP(S) server standing in for Vault, for the transport-level
 * tests of {@link VaultSshClient}: it records every request exactly as it
 * arrived and answers from a per-route script. The protocol-level behaviour of
 * the real servers is covered by the integration tests against Vault and
 * OpenBao.
 */
final class VaultStub implements AutoCloseable {

	record Recorded(String method, String path, Map<String, List<String>> headers, String body) {

		String header(String name) {
			List<String> values = headers.get(name);
			return values == null || values.isEmpty() ? null : values.get(0);
		}
	}

	@FunctionalInterface
	interface Script {
		void answer(HttpExchange exchange, Recorded request) throws IOException;
	}

	final List<Recorded> requests = new CopyOnWriteArrayList<>();
	private final Map<String, Script> routes = new ConcurrentHashMap<>();
	private final HttpServer server;

	private VaultStub(HttpServer server) {
		this.server = server;
		server.setExecutor(Executors.newCachedThreadPool());
		server.createContext("/", this::handle);
		server.start();
	}

	static VaultStub http() {
		try {
			return new VaultStub(HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0));
		} catch (IOException e) {
			throw new UncheckedIOException(e);
		}
	}

	static VaultStub https(SSLContext serverContext) {
		try {
			HttpsServer server = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
			server.setHttpsConfigurator(new HttpsConfigurator(serverContext));
			return new VaultStub(server);
		} catch (IOException e) {
			throw new UncheckedIOException(e);
		}
	}

	String address(String scheme) {
		return scheme + "://127.0.0.1:" + server.getAddress().getPort();
	}

	VaultStub on(String method, String path, Script script) {
		routes.put(method + " " + path, script);
		return this;
	}

	VaultStub json(String method, String path, int status, String body) {
		return on(method, path, (exchange, request) -> respond(exchange, status, body));
	}

	static void respond(HttpExchange exchange, int status, String body) throws IOException {
		byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
		exchange.getResponseHeaders().add("Content-Type", "application/json");
		exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
		if (bytes.length > 0) {
			exchange.getResponseBody().write(bytes);
		}
		exchange.close();
	}

	private void handle(HttpExchange exchange) throws IOException {
		String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
		Map<String, List<String>> headers = new java.util.TreeMap<>(String.CASE_INSENSITIVE_ORDER);
		exchange.getRequestHeaders().forEach((name, values) -> headers.put(name, List.copyOf(values)));
		Recorded request = new Recorded(exchange.getRequestMethod(), exchange.getRequestURI().getRawPath(), headers,
				body);
		requests.add(request);
		Script script = routes.get(request.method() + " " + request.path());
		if (script == null) {
			respond(exchange, 404, "{\"errors\":[\"no handler for route\"]}");
			return;
		}
		script.answer(exchange, request);
	}

	@Override
	public void close() {
		server.stop(0);
	}
}
