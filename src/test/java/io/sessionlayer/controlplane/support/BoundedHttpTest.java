package io.sessionlayer.controlplane.support;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class BoundedHttpTest {

	private static final Duration BOUND = Duration.ofMillis(500);

	private final HttpClient http = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY)
			.version(HttpClient.Version.HTTP_1_1).build();
	private OneShotServer server;

	/**
	 * {@link HttpClient#close} waits for exchanges still in flight - forever, for
	 * one whose body never ends - so the client is shut down without waiting.
	 */
	@AfterEach
	void stop() throws IOException {
		http.shutdownNow();
		if (server != null) {
			server.close();
		}
	}

	@Test
	void aCompleteResponseIsReturned() throws Exception {
		server = new OneShotServer("HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}");

		HttpResponse<String> response = BoundedHttp.send(http, request("/v1/sys/health"),
				HttpResponse.BodyHandlers.ofString(), BOUND);

		assertThat(response.statusCode()).isEqualTo(200);
		assertThat(response.body()).isEqualTo("{\"ok\":true}");
	}

	/**
	 * The request timeout alone stops at the response headers, so this exchange
	 * would wait forever on the missing body; the bound ends it and closes the
	 * connection.
	 */
	@Test
	void aBodyThatNeverFinishesFailsWithinTheBoundAndTheConnectionIsClosed() throws Exception {
		server = new OneShotServer("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{\"data\":");

		long started = System.nanoTime();
		Throwable failure = assertTimeoutPreemptively(Duration.ofSeconds(10), () -> catchThrowable(() -> BoundedHttp
				.send(http, request("/v1/ssh/config/ca"), HttpResponse.BodyHandlers.ofString(), BOUND)));

		assertThat(failure).isInstanceOf(HttpTimeoutException.class)
				.hasMessage("GET /v1/ssh/config/ca did not complete within PT0.5S");
		assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(5));
		assertThat(server.closedByClient.await(5, TimeUnit.SECONDS)).as("the client closed the connection").isTrue();
	}

	@Test
	void aTransportFailureIsReportedAsItself() throws Exception {
		int port;
		try (ServerSocket closed = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
			port = closed.getLocalPort();
		}

		Throwable failure = catchThrowable(() -> BoundedHttp.send(http, request(port, "/v1/sys/health"),
				HttpResponse.BodyHandlers.ofString(), BOUND));

		assertThat(failure).isInstanceOf(ConnectException.class);
	}

	private HttpRequest request(String path) {
		return request(server.port(), path);
	}

	private static HttpRequest request(int port, String path) {
		return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path)).GET().build();
	}

	/**
	 * Accepts one connection, reads the request head, writes {@code answer}
	 * verbatim, then waits for the client to close its end.
	 */
	private static final class OneShotServer implements AutoCloseable {

		final CountDownLatch closedByClient = new CountDownLatch(1);
		private final ServerSocket socket;
		private volatile Socket accepted;

		OneShotServer(String answer) throws IOException {
			this.socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
			Thread.ofVirtual().name("bounded-http-stub").start(() -> {
				try (Socket connection = socket.accept()) {
					accepted = connection;
					InputStream in = connection.getInputStream();
					readHead(in);
					connection.getOutputStream().write(answer.getBytes(StandardCharsets.US_ASCII));
					connection.getOutputStream().flush();
					if (in.read() == -1) {
						closedByClient.countDown();
					}
				} catch (IOException e) {
					// a reset is the client closing too
					closedByClient.countDown();
				}
			});
		}

		int port() {
			return socket.getLocalPort();
		}

		private static void readHead(InputStream in) throws IOException {
			ByteArrayOutputStream head = new ByteArrayOutputStream();
			int b;
			while ((b = in.read()) != -1) {
				head.write(b);
				if (head.toString(StandardCharsets.US_ASCII).endsWith("\r\n\r\n")) {
					return;
				}
			}
		}

		@Override
		public void close() throws IOException {
			socket.close();
			Socket connection = accepted;
			if (connection != null) {
				connection.close();
			}
		}
	}
}
