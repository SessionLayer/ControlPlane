package io.sessionlayer.controlplane.web;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * Code entry has its own limit, far below the Gateway's poll limit (left at
 * 1000 here): every try is a guess at a user code.
 */
class CodeEntryRateLimitIT extends AbstractClientAddressIT {

	@DynamicPropertySource
	static void tightCodeEntryLimit(DynamicPropertyRegistry registry) {
		registry.add("sessionlayer.auth.code-entry.max", () -> "2");
	}

	@Test
	void codeEntryIsLimitedPerClientSeparatelyFromPolling() {
		submitCode("AAAA-AAAA", null, null).expectStatus().isBadRequest();
		submitCode("BBBB-BBBB", null, null).expectStatus().isBadRequest();

		submitCode("CCCC-CCCC", null, null).expectStatus().isEqualTo(HttpStatus.TOO_MANY_REQUESTS);
	}
}
