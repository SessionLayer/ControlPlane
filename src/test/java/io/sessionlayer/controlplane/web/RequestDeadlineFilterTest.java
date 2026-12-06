package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

class RequestDeadlineFilterTest {

	private ServerWebExchange exchange() {
		return MockServerWebExchange.from(MockServerHttpRequest.get("/v1/audit-events").build());
	}

	@Test
	void aWedgedDownstreamGetsAClean504InsteadOfHangingForever() {
		RequestDeadlineProperties properties = new RequestDeadlineProperties();
		properties.setRequestTimeout(Duration.ofMillis(100));
		RequestDeadlineFilter filter = new RequestDeadlineFilter(properties);
		ServerWebExchange exchange = exchange();

		filter.filter(exchange, ex -> Mono.never()).block(Duration.ofSeconds(2));

		assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.GATEWAY_TIMEOUT);
	}

	// W-30: the 504 reaches the client as an RFC 9457 problem, not an empty body.
	@Test
	void theDeadline504IsAProblemDocumentBehindTheProblemFilter() {
		RequestDeadlineProperties properties = new RequestDeadlineProperties();
		properties.setRequestTimeout(Duration.ofMillis(100));
		RequestDeadlineFilter deadline = new RequestDeadlineFilter(properties);
		MockServerWebExchange exchange = MockServerWebExchange
				.from(MockServerHttpRequest.get("/v1/audit-events").build());

		new ProblemResponseFilter().filter(exchange, ex -> deadline.filter(ex, inner -> Mono.never()))
				.block(Duration.ofSeconds(2));

		assertThat(exchange.getResponse().getStatusCode()).isEqualTo(HttpStatus.GATEWAY_TIMEOUT);
		assertThat(exchange.getResponse().getHeaders().getContentType())
				.isEqualTo(org.springframework.http.MediaType.APPLICATION_PROBLEM_JSON);
		assertThat(exchange.getResponse().getBodyAsString().block(Duration.ofSeconds(2)))
				.isEqualTo("{\"type\":\"about:blank\",\"title\":\"Gateway Timeout\",\"status\":504}");
	}

	@Test
	void aRequestThatCompletesWellWithinTheDeadlineIsUntouched() {
		RequestDeadlineProperties properties = new RequestDeadlineProperties();
		properties.setRequestTimeout(Duration.ofSeconds(5));
		RequestDeadlineFilter filter = new RequestDeadlineFilter(properties);
		ServerWebExchange exchange = exchange();

		filter.filter(exchange, ex -> Mono.empty()).block(Duration.ofSeconds(2));

		assertThat(exchange.getResponse().getStatusCode()).isNotEqualTo(HttpStatus.GATEWAY_TIMEOUT);
	}
}
