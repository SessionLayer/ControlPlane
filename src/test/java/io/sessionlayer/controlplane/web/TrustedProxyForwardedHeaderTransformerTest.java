package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.ServerWebExchange;

class TrustedProxyForwardedHeaderTransformerTest {

	private static final InetSocketAddress PROXY = new InetSocketAddress(InetAddress.ofLiteral("10.0.0.6"), 51000);
	private static final InetSocketAddress DIRECT = new InetSocketAddress(InetAddress.ofLiteral("203.0.113.9"), 51000);

	private final TrustedProxyForwardedHeaderTransformer transformer = new TrustedProxyForwardedHeaderTransformer(
			new ClientAddressResolver(List.of("10.0.0.0/8")));

	@Test
	void anUntrustedPeerKeepsItsOwnAddressAndUriAndLosesEveryForwardingHeader() {
		ServerHttpRequest out = transformer.apply(request(DIRECT).header("X-Forwarded-For", "198.51.100.7")
				.header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", "attacker.example")
				.header("Forwarded", "for=198.51.100.7").header("X-Forwarded-Prefix", "/evil").build());

		assertThat(out.getRemoteAddress()).isEqualTo(DIRECT);
		assertThat(out.getURI().toString()).isEqualTo("http://cp.internal:8080/v1/auth/verify");
		assertThat(out.getPath().value()).isEqualTo("/v1/auth/verify");
		assertThat(out.getHeaders().headerNames()).noneMatch(name -> name.toLowerCase().contains("forwarded"));
		assertThat(ClientAddresses.sourceIp(exchange(out))).isEqualTo("203.0.113.9");
	}

	@Test
	void aTrustedProxyStatesAResolvedClientAddressAndTheExternalScheme() {
		ServerHttpRequest out = transformer.apply(request(PROXY).header("X-Forwarded-For", "192.0.2.66, 198.51.100.7")
				.header("X-Forwarded-Proto", "https").header("X-Forwarded-Host", "cp.example.com").build());

		assertThat(out.getRemoteAddress().getAddress()).isEqualTo(InetAddress.ofLiteral("198.51.100.7"));
		assertThat(out.getRemoteAddress().isUnresolved()).isFalse();
		assertThat(out.getURI().getScheme()).isEqualTo("https");
		assertThat(out.getURI().getHost()).isEqualTo("cp.example.com");
		assertThat(out.getHeaders().headerNames()).noneMatch(name -> name.toLowerCase().contains("forwarded"));
		assertThat(ClientAddresses.sourceIp(exchange(out))).isEqualTo("198.51.100.7");
	}

	@Test
	void theStandardForwardedHeaderIsNeverAnAddressSourceEvenFromATrustedProxy() {
		ServerHttpRequest out = transformer.apply(request(PROXY).header("Forwarded", "for=198.51.100.7").build());

		assertThat(out.getRemoteAddress().getAddress()).isEqualTo(PROXY.getAddress());
		assertThat(out.getHeaders().containsHeader("Forwarded")).isFalse();
	}

	@Test
	void theForwardedPrefixIsNeverApplied() {
		ServerHttpRequest out = transformer.apply(
				request(PROXY).header("X-Forwarded-For", "198.51.100.7").header("X-Forwarded-Prefix", "/x").build());

		assertThat(out.getPath().value()).isEqualTo("/v1/auth/verify");
		assertThat(out.getPath().contextPath().value()).isEmpty();
	}

	@Test
	void aRequestWithoutForwardingHeadersIsLeftAlone() {
		MockServerHttpRequest in = request(PROXY).build();

		assertThat(transformer.apply(in)).isSameAs(in);
	}

	@Test
	void anUnresolvedPeerIsNotTrustedAndReadsAsUnknown() {
		InetSocketAddress unresolved = InetSocketAddress.createUnresolved("10.0.0.6", 51000);
		ServerHttpRequest out = transformer
				.apply(request(unresolved).header("X-Forwarded-For", "198.51.100.7").build());

		assertThat(out.getRemoteAddress()).isEqualTo(unresolved);
		assertThat(ClientAddresses.sourceIp(exchange(out))).isNull();
	}

	private static MockServerHttpRequest.BaseBuilder<?> request(InetSocketAddress peer) {
		return MockServerHttpRequest.get("http://cp.internal:8080/v1/auth/verify").remoteAddress(peer);
	}

	private static ServerWebExchange exchange(ServerHttpRequest request) {
		return MockServerWebExchange.from(MockServerHttpRequest.get("/").build()).mutate().request(request).build();
	}
}
