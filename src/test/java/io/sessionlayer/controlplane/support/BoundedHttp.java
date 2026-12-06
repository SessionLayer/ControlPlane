package io.sessionlayer.controlplane.support;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * A JDK HTTP client exchange bounded from the request to the last byte of the
 * response, for the fixtures that talk to the Vault and OpenBao dev servers.
 *
 * <p>
 * {@link HttpRequest#timeout} stops counting once the response headers arrive,
 * so a server that sends headers and then never finishes the body holds
 * {@link HttpClient#send} forever - and a test thread waiting on it hangs the
 * whole integration-test run instead of failing. Here the complete response is
 * awaited for at most the bound, and the exchange is cancelled after it, which
 * closes the connection.
 */
final class BoundedHttp {

	private BoundedHttp() {
	}

	/**
	 * Sends {@code request} and waits at most {@code bound} for the whole response.
	 *
	 * @throws HttpTimeoutException
	 *             the response was not complete within {@code bound}
	 */
	static <T> HttpResponse<T> send(HttpClient http, HttpRequest request, HttpResponse.BodyHandler<T> body,
			Duration bound) throws IOException, InterruptedException {
		CompletableFuture<HttpResponse<T>> pending = http.sendAsync(request, body);
		try {
			return pending.get(bound.toNanos(), TimeUnit.NANOSECONDS);
		} catch (TimeoutException e) {
			pending.cancel(true);
			throw new HttpTimeoutException(
					request.method() + " " + request.uri().getRawPath() + " did not complete within " + bound);
		} catch (InterruptedException e) {
			pending.cancel(true);
			throw e;
		} catch (ExecutionException e) {
			if (e.getCause() instanceof IOException io) {
				throw io;
			}
			throw new IOException(request.method() + " " + request.uri().getRawPath() + " failed", e.getCause());
		}
	}
}
