package io.sessionlayer.controlplane.web;

import java.nio.charset.StandardCharsets;
import org.reactivestreams.Publisher;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.http.server.reactive.ServerHttpResponseDecorator;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

/**
 * Gives every error response a body: an error status completed without one - a
 * 401 challenge or 403 from the security chain, a bare {@code 403}/{@code 404}
 * a controller returns, the request-deadline {@code 504} - is answered with an
 * {@code about:blank} RFC 9457 problem document carrying the status and its
 * phrase. A response that already wrote a body is left alone, so problem
 * documents with a detail, and the token endpoint's RFC 6749 error object, pass
 * through unchanged.
 *
 * <p>
 * Ordered first, so it wraps every other filter, including the request deadline
 * and the security chain.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
class ProblemResponseFilter implements WebFilter {

	@Override
	public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
		boolean head = HttpMethod.HEAD.equals(exchange.getRequest().getMethod());
		return chain.filter(exchange.mutate().response(new ProblemOnEmptyError(exchange.getResponse(), head)).build());
	}

	static byte[] aboutBlank(HttpStatusCode status) {
		HttpStatus known = HttpStatus.resolve(status.value());
		String title = known == null ? "Error" : known.getReasonPhrase();
		return ("{\"type\":\"about:blank\",\"title\":\"" + title + "\",\"status\":" + status.value() + "}")
				.getBytes(StandardCharsets.UTF_8);
	}

	private static final class ProblemOnEmptyError extends ServerHttpResponseDecorator {

		private final boolean head;
		private volatile boolean bodyWritten;

		ProblemOnEmptyError(ServerHttpResponse delegate, boolean head) {
			super(delegate);
			this.head = head;
		}

		@Override
		public Mono<Void> writeWith(Publisher<? extends DataBuffer> body) {
			bodyWritten = true;
			return super.writeWith(body);
		}

		@Override
		public Mono<Void> writeAndFlushWith(Publisher<? extends Publisher<? extends DataBuffer>> body) {
			bodyWritten = true;
			return super.writeAndFlushWith(body);
		}

		@Override
		public Mono<Void> setComplete() {
			HttpStatusCode status = getStatusCode();
			if (bodyWritten || head || isCommitted() || status == null || !status.isError()) {
				return super.setComplete();
			}
			bodyWritten = true;
			byte[] problem = aboutBlank(status);
			getHeaders().setContentType(MediaType.APPLICATION_PROBLEM_JSON);
			getHeaders().setContentLength(problem.length);
			return super.writeWith(Mono.fromSupplier(() -> bufferFactory().wrap(problem)));
		}
	}
}
