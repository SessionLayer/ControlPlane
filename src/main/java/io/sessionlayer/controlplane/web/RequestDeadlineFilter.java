package io.sessionlayer.controlplane.web;

import java.time.Duration;
import java.util.concurrent.TimeoutException;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebFilter;
import org.springframework.web.server.WebFilterChain;
import reactor.core.publisher.Mono;

// Just inside ProblemResponseFilter, which turns the bare 504 into a problem document.
@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 1)
class RequestDeadlineFilter implements WebFilter {

	private final Duration timeout;

	RequestDeadlineFilter(RequestDeadlineProperties properties) {
		this.timeout = properties.getRequestTimeout();
	}

	@Override
	public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
		return chain.filter(exchange).timeout(timeout).onErrorResume(TimeoutException.class, e -> {
			if (exchange.getResponse().isCommitted()) {
				return Mono.empty();
			}
			exchange.getResponse().setStatusCode(HttpStatus.GATEWAY_TIMEOUT);
			return exchange.getResponse().setComplete();
		});
	}
}
