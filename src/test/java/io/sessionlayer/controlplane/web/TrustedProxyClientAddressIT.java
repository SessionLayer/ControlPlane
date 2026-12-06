package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.device.DeviceFlowService;
import java.net.URI;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * 127.0.0.1 plays the load balancer: it is the one trusted proxy, and each
 * request carries the {@code X-Forwarded-For} it would append.
 */
class TrustedProxyClientAddressIT extends AbstractClientAddressIT {

	@DynamicPropertySource
	static void trustLoopbackAsTheProxy(DynamicPropertyRegistry registry) {
		registry.add("sessionlayer.web.trusted-proxies", () -> "127.0.0.1/32");
	}

	@Autowired
	DeviceFlowService deviceFlowService;

	@Test
	void theHopTheProxyAppendedIsTheClientAndAClientWrittenHopIsIgnored() {
		token("192.0.2.66, 198.51.100.7").expectStatus().isUnauthorized();

		assertThat(bucketCount("token:198.51.100.7")).isEqualTo(1L);
		assertThat(bucketCount("token:192.0.2.66")).isNull();
		assertThat(bucketCount("token:127.0.0.1")).isNull();
		assertThat(latestAuditSourceIp("machine.token.issue", "denied")).contains("198.51.100.7");
	}

	@Test
	void distinctClientsBehindTheProxyGetDistinctBuckets() {
		token("198.51.100.10").expectStatus().isUnauthorized();
		token("198.51.100.10").expectStatus().isUnauthorized();
		token("198.51.100.10").expectStatus().isUnauthorized();
		token("198.51.100.10").expectStatus().isEqualTo(429);

		token("198.51.100.11").expectStatus().isUnauthorized();
		assertThat(bucketCount("token:198.51.100.11")).isEqualTo(1L);
	}

	/**
	 * Rotating through one IPv6 /64 does not buy fresh buckets; the next /64 does.
	 */
	@Test
	void ipv6ClientsBehindTheProxyAreKeyedByTheirSlash64() {
		token("2001:db8:5:6::1").expectStatus().isUnauthorized();
		token("2001:db8:5:6::2").expectStatus().isUnauthorized();
		token("2001:db8:5:6:ffff::3").expectStatus().isUnauthorized();
		token("2001:db8:5:6::4").expectStatus().isEqualTo(429);

		token("2001:db8:5:7::1").expectStatus().isUnauthorized();
		assertThat(bucketCount("token:2001:db8:5:7:0:0:0:0/64")).isEqualTo(1L);
		assertThat(latestAuditSourceIp("machine.token.issue", "denied")).contains("2001:db8:5:7:0:0:0:1");
	}

	@Test
	void withoutAForwardedForTheProxyIsKeyedAsItself() {
		token(null).expectStatus().isUnauthorized();

		assertThat(bucketCount("token:127.0.0.1")).isEqualTo(1L);
	}

	@Test
	void anUnusableHopFallsBackToTheProxyRatherThanToAnEmptyBucket() {
		token("unknown").expectStatus().isUnauthorized();

		assertThat(bucketCount("token:127.0.0.1")).isEqualTo(1L);
		assertThat(bucketCount("token:")).isNull();
	}

	/** The hatch's CIDR gate reads the same resolver as the rate limiter. */
	@Test
	void theBasicGateChecksTheResolvedClient() {
		basic("198.51.100.7").expectStatus().isForbidden();

		basic("198.51.100.7, 203.0.113.5").expectStatus().isUnauthorized();
		basic(null).expectStatus().isUnauthorized();
	}

	/**
	 * The browser address the device flow is correlated with, and audited under, is
	 * the resolved one: a browser on the SSH client's address matches, one
	 * elsewhere does not.
	 */
	@Test
	void deviceFlowSourceMatchUsesTheResolvedBrowserAddress() {
		assertThat(approveFrom("198.51.100.20", "198.51.100.20")).isTrue();
		assertThat(latestAuditSourceIp("device.approve", "success")).contains("198.51.100.20");
		assertThat(latestAuditSourceIp("oidc.login", "success")).contains("198.51.100.20");

		assertThat(approveFrom("198.51.100.21", "203.0.113.30")).isFalse();
		assertThat(latestAuditSourceIp("device.approve", "success")).contains("203.0.113.30");
	}

	private Boolean approveFrom(String sshSourceIp, String browserIp) {
		DeviceFlowService.Begun begun = deviceFlowService.begin(sshSourceIp, null).block();
		URI authorize = beginSignIn("/v1/auth/verify?user_code=" + begun.userCode(), browserIp);
		assertThat(signInSourceIp(authorize)).isEqualTo(browserIp);

		Map<String, String> params = query(authorize);
		String code = "code-" + UUID.randomUUID();
		IDP.registerCode(code, "sub-ip", "erin@corp.example", List.of(), "sessionlayer-cp", params.get("nonce"),
				Instant.now().plusSeconds(300));
		http.get().uri("/v1/auth/callback?code={code}&state={state}", code, params.get("state"))
				.headers(h -> forwardedFor(h, browserIp)).exchange().expectStatus().isOk();

		return db.sql("SELECT approver_source_ip, source_context_match FROM runtime.device_flow WHERE id = :id")
				.bind("id", begun.deviceFlowId()).map(row -> {
					assertThat(row.get("approver_source_ip", String.class)).isEqualTo(browserIp);
					return row.get("source_context_match", Boolean.class);
				}).one().block();
	}
}
