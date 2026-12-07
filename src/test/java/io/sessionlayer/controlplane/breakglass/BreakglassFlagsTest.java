package io.sessionlayer.controlplane.breakglass;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/**
 * FR-ACC-6, Q-8=a: a break-glass token needs a signature that asserted user
 * presence (0x01) and user verification (0x04); other authenticator bits
 * neither help nor hurt.
 */
class BreakglassFlagsTest {

	@Test
	void bothFlagsAreRequiredAndVerificationIsNamedFirst() {
		assertThat(BreakglassResolutionService.missingAssertion(0x05)).isNull();
		assertThat(BreakglassResolutionService.missingAssertion(0xC5)).isNull();
		assertThat(BreakglassResolutionService.missingAssertion(0x01)).isEqualTo("user_verification_missing");
		assertThat(BreakglassResolutionService.missingAssertion(0x00)).isEqualTo("user_verification_missing");
		assertThat(BreakglassResolutionService.missingAssertion(0xFA)).isEqualTo("user_verification_missing");
		assertThat(BreakglassResolutionService.missingAssertion(0x04)).isEqualTo("user_presence_missing");
		assertThat(BreakglassResolutionService.missingAssertion(null)).as("not reported")
				.isEqualTo("user_verification_missing");
	}
}
