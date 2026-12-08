package io.sessionlayer.controlplane.web;

import io.sessionlayer.controlplane.data.DatabaseTimeouts;
import java.util.LinkedHashMap;
import java.util.Map;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebExchange;
import org.springframework.web.server.WebExceptionHandler;
import reactor.core.publisher.Mono;
import tools.jackson.databind.ObjectMapper;

/**
 * Errors no controller advice handled - an unknown route, a method or media
 * type the route does not take, an unexpected exception - as RFC 9457 problem
 * documents instead of the framework's own error JSON. Ordered ahead of Spring
 * Boot's error handler (order -1).
 *
 * <p>
 * A framework 4xx keeps its reason as {@code detail}; it names what was wrong
 * with the request. A 5xx says nothing beyond its status: the exception is
 * logged, never echoed.
 */
@Component
@Order(-2)
class ProblemWebExceptionHandler implements WebExceptionHandler {

	private static final Logger LOG = LoggerFactory.getLogger(ProblemWebExceptionHandler.class);

	private final ObjectMapper json;

	ProblemWebExceptionHandler(ObjectMapper json) {
		this.json = json;
	}

	@Override
	public Mono<Void> handle(ServerWebExchange exchange, Throwable failure) {
		ServerHttpResponse response = exchange.getResponse();
		if (response.isCommitted()) {
			return Mono.error(failure);
		}
		HttpStatusCode status;
		String detail = null;
		boolean databaseTimeout = false;
		if (failure instanceof ResponseStatusException rse) {
			status = rse.getStatusCode();
			response.getHeaders().putAll(rse.getHeaders());
			if (status.is4xxClientError()) {
				detail = rse.getReason();
			}
		} else if (DatabaseTimeouts.isTimeout(failure)) {
			// Postgres ended a statement at sessionlayer.database.statement-timeout or
			// lock-timeout: the 504 the request deadline would give, only sooner.
			status = HttpStatus.GATEWAY_TIMEOUT;
			databaseTimeout = true;
		} else {
			status = HttpStatus.INTERNAL_SERVER_ERROR;
		}
		if (databaseTimeout) {
			LOG.warn("request {} {} exceeded a database timeout: {}", exchange.getRequest().getMethod(),
					exchange.getRequest().getPath(), failure.getMessage());
		} else if (status.is5xxServerError()) {
			LOG.error("request {} {} failed", exchange.getRequest().getMethod(), exchange.getRequest().getPath(),
					failure);
		}
		Map<String, Object> problem = new LinkedHashMap<>();
		problem.put("type", "about:blank");
		HttpStatus known = HttpStatus.resolve(status.value());
		problem.put("title", known == null ? "Error" : known.getReasonPhrase());
		problem.put("status", status.value());
		if (detail != null && !detail.isBlank()) {
			problem.put("detail", detail);
		}
		byte[] body = json.writeValueAsBytes(problem);
		response.setStatusCode(status);
		response.getHeaders().setContentType(MediaType.APPLICATION_PROBLEM_JSON);
		response.getHeaders().setContentLength(body.length);
		return response.writeWith(Mono.fromSupplier(() -> response.bufferFactory().wrap(body)));
	}
}
