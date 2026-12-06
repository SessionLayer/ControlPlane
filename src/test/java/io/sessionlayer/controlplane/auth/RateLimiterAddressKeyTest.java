package io.sessionlayer.controlplane.auth;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class RateLimiterAddressKeyTest {

	/**
	 * One IPv6 subscriber typically holds a whole /64, so each of its addresses
	 * must land in one bucket; IPv4 stays per address.
	 */
	@ParameterizedTest
	@CsvSource(value = {"198.51.100.7|198.51.100.7", "2001:db8:1:2::1|2001:db8:1:2:0:0:0:0/64",
			"2001:db8:1:2:ffff:ffff:ffff:ffff|2001:db8:1:2:0:0:0:0/64",
			"2001:0DB8:0001:0002:0:0:0:9|2001:db8:1:2:0:0:0:0/64", "2001:db8:1:3::1|2001:db8:1:3:0:0:0:0/64",
			"::ffff:198.51.100.7|198.51.100.7", "::1|0:0:0:0:0:0:0:0/64",
			"not-an-address|not-an-address"}, delimiter = '|')
	void addressesAreKeyedPerIpv4AddressAndPerIpv6Slash64(String ip, String key) {
		assertThat(RateLimiter.addressKey(ip)).isEqualTo(key);
	}

	@ParameterizedTest
	@CsvSource(value = {"''", "' '"})
	void anUnknownAddressIsTheOneSharedBucket(String ip) {
		assertThat(RateLimiter.addressKey(ip)).isEmpty();
		assertThat(RateLimiter.addressKey(null)).isEmpty();
	}
}
