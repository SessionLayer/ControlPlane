package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.URI;
import org.junit.jupiter.api.Test;

/**
 * The shipped default: no trusted proxies. The peer, 127.0.0.1, is a client
 * talking to the Control Plane directly, and whatever it writes in
 * {@code X-Forwarded-For} is dropped unread.
 */
class DirectClientAddressIT extends AbstractClientAddressIT {

	@Test
	void aForgedForwardedForIsIgnoredAndTheClientIsKeyedByItsRealAddress() {
		token("198.51.100.7").expectStatus().isUnauthorized();

		assertThat(bucketCount("token:127.0.0.1")).isEqualTo(1L);
		assertThat(bucketCount("token:198.51.100.7")).isNull();
		assertThat(bucketCount("token:")).isNull();
		assertThat(latestAuditSourceIp("machine.token.issue", "denied")).contains("127.0.0.1");
	}

	@Test
	void rotatingForgedAddressesDoesNotBuyFreshBuckets() {
		token("198.51.100.1").expectStatus().isUnauthorized();
		token("198.51.100.2").expectStatus().isUnauthorized();
		token("198.51.100.3").expectStatus().isUnauthorized();

		token("198.51.100.4").expectStatus().isEqualTo(429);
	}

	@Test
	void aForgedForwardedForCannotDrainAnotherClientsBucket() {
		token("198.51.100.50").expectStatus().isUnauthorized();
		token("198.51.100.50").expectStatus().isUnauthorized();
		token("198.51.100.50").expectStatus().isUnauthorized();

		assertThat(bucketCount("token:198.51.100.50")).isNull();
	}

	/** 198.51.100.0/24 is the hatch's allowed range; 127.0.0.1 is not in it. */
	@Test
	void aForgedForwardedForInsideTheBasicCidrsDoesNotOpenTheGate() {
		basic("198.51.100.7").expectStatus().isUnauthorized();
		basic(null).expectStatus().isUnauthorized();
	}

	@Test
	void theVerificationPageRecordsTheRealBrowserAddress() {
		URI authorize = beginSignIn("/v1/auth/verify", "198.51.100.7");

		assertThat(signInSourceIp(authorize)).isEqualTo("127.0.0.1");
		assertThat(bucketCount("verify:127.0.0.1")).isEqualTo(1L);
		assertThat(bucketCount("verify:198.51.100.7")).isNull();
	}
}
