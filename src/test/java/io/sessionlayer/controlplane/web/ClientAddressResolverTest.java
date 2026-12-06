package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetAddress;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class ClientAddressResolverTest {

	private static final InetAddress PROXY = ip("10.0.0.6");
	private static final InetAddress DIRECT_CLIENT = ip("203.0.113.9");

	private final ClientAddressResolver resolver = new ClientAddressResolver(List.of("10.0.0.0/8", "fd00::/32"));

	@Test
	void withNoTrustedProxiesTheHeaderIsNeverRead() {
		ClientAddressResolver trustsNobody = new ClientAddressResolver(List.of());

		assertThat(trustsNobody.resolve(PROXY, List.of("198.51.100.7"))).isEqualTo(PROXY);
		assertThat(trustsNobody.isTrustedProxy(PROXY)).isFalse();
	}

	@Test
	void aPeerThatIsNotATrustedProxySpeaksForItself() {
		assertThat(resolver.resolve(DIRECT_CLIENT, List.of("198.51.100.7"))).isEqualTo(DIRECT_CLIENT);
	}

	@Test
	void aTrustedProxysSingleHopIsTheClient() {
		assertThat(resolver.resolve(PROXY, List.of("198.51.100.7"))).isEqualTo(ip("198.51.100.7"));
	}

	@Test
	void theRightMostUntrustedHopWinsOverWhatTheClientWroteOnTheLeft() {
		// The client sent "X-Forwarded-For: 192.0.2.66"; the proxy appended the
		// address it actually saw.
		assertThat(resolver.resolve(PROXY, List.of("192.0.2.66, 198.51.100.7"))).isEqualTo(ip("198.51.100.7"));
	}

	@Test
	void trustedHopsAreSkippedRightToLeft() {
		assertThat(resolver.resolve(PROXY, List.of("192.0.2.66, 198.51.100.7, 10.1.2.3, 10.0.0.5")))
				.isEqualTo(ip("198.51.100.7"));
	}

	@Test
	void severalHeaderFieldsAreOneListInOrder() {
		assertThat(resolver.resolve(PROXY, List.of("192.0.2.66", "198.51.100.7"))).isEqualTo(ip("198.51.100.7"));
	}

	@Test
	void whenEveryHopIsTrustedTheFurthestOneIsUsed() {
		assertThat(resolver.resolve(PROXY, List.of("10.9.9.9, 10.0.0.5"))).isEqualTo(ip("10.9.9.9"));
	}

	@Test
	void anUnparseableRightMostHopFallsBackToTheProxyItself() {
		assertThat(resolver.resolve(PROXY, List.of("198.51.100.7, unknown"))).isEqualTo(PROXY);
	}

	@Test
	void anUnparseableHopBehindATrustedHopStopsAtThatTrustedHop() {
		assertThat(resolver.resolve(PROXY, List.of("198.51.100.7, garbage, 10.0.0.5"))).isEqualTo(ip("10.0.0.5"));
	}

	@Test
	void anEmptyElementIsNotSkippedOver() {
		assertThat(resolver.resolve(PROXY, List.of("198.51.100.7, "))).isEqualTo(PROXY);
		assertThat(resolver.resolve(PROXY, List.of("198.51.100.7,,10.0.0.5"))).isEqualTo(ip("10.0.0.5"));
	}

	@Test
	void ipv6ProxiesAndClientsResolve() {
		assertThat(resolver.resolve(ip("fd00::6"), List.of("2001:db8::7"))).isEqualTo(ip("2001:db8::7"));
		assertThat(resolver.resolve(ip("fd00::6"), List.of("[2001:db8::7]:4711, fd00::5")))
				.isEqualTo(ip("2001:db8::7"));
	}

	@Test
	void anAbsentHeaderOrPeerLeavesThePeer() {
		assertThat(resolver.resolve(PROXY, null)).isEqualTo(PROXY);
		assertThat(resolver.resolve(PROXY, List.of())).isEqualTo(PROXY);
		assertThat(resolver.resolve(null, List.of("198.51.100.7"))).isNull();
	}

	@Test
	void aScopedPeerIsNeverATrustedProxy() throws Exception {
		ClientAddressResolver linkLocal = new ClientAddressResolver(List.of("fe80::/64"));
		InetAddress scoped = java.net.Inet6Address.getByAddress(null, ip("fe80::1").getAddress(), 2);

		assertThat(linkLocal.isTrustedProxy(scoped)).isFalse();
		assertThat(linkLocal.resolve(scoped, List.of("198.51.100.7"))).isEqualTo(scoped);
		assertThat(resolver.isTrustedProxy(null)).isFalse();
	}

	@ParameterizedTest
	@CsvSource({"198.51.100.7, 198.51.100.7", "198.51.100.7:4711, 198.51.100.7", "' 198.51.100.7 ', 198.51.100.7",
			"2001:db8::7, 2001:db8::7", "[2001:db8::7], 2001:db8::7", "[2001:db8::7]:443, 2001:db8::7",
			"::ffff:198.51.100.7, 198.51.100.7"})
	void hopFormatsLoadBalancersEmitAreAccepted(String hop, String expected) {
		assertThat(ClientAddressResolver.parseHop(hop)).isEqualTo(ip(expected));
	}

	@ParameterizedTest
	@ValueSource(strings = {"", "unknown", "_hidden", "proxy.example", "198.51.100", "198.051.100.7", "198.51.100.256",
			"0x7f.0.0.1", "198.51.100.7:", "198.51.100.7:99999", "198.51.100.7:http", "fe80::1%2", "fe80::1%eth0",
			"[fe80::1%2]", "[198.51.100.7]", "[2001:db8::7", "[2001:db8::7]x", "[ 2001:db8::7 ]", "2001:db8::7]:443",
			"for=198.51.100.7"})
	void anythingElseIsNotAnAddress(String hop) {
		assertThat(ClientAddressResolver.parseHop(hop)).isNull();
	}

	@ParameterizedTest
	@ValueSource(strings = {"10.0.0.1", "10.0.0.0/33", "fd00::/129", "10.0.0.0/x", "proxy.example/32", " "})
	void anUnusableEntryRefusesToStartAndNamesIt(String entry) {
		assertThatThrownBy(() -> new ClientAddressResolver(List.of("192.0.2.0/24", entry)))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("sessionlayer.web.trusted-proxies");
	}

	@ParameterizedTest
	@ValueSource(strings = {"0.0.0.0/0", "::/0", "10.0.0.0/ 0", "0.0.0.0/1", "128.0.0.0/1", "10.0.0.0/7", "::/1",
			"8000::/1", "2001:db8::/31"})
	void trustingMostOfTheAddressSpaceIsRefused(String entry) {
		assertThatThrownBy(() -> new ClientAddressResolver(List.of(entry))).isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("trusts too much of the address space");
	}

	@ParameterizedTest
	@ValueSource(strings = {"10.0.0.0/8", "2001:db8::/32", "192.0.2.10/32", "2001:db8::10/128"})
	void theWidestAcceptedRangesStart(String entry) {
		assertThat(new ClientAddressResolver(List.of(entry)).trustedProxies()).containsExactly(entry);
	}

	@Test
	void entriesAreTrimmed() {
		assertThat(new ClientAddressResolver(List.of(" 10.0.0.0/8 ")).trustedProxies()).containsExactly("10.0.0.0/8");
	}

	private static InetAddress ip(String literal) {
		return InetAddress.ofLiteral(literal);
	}
}
