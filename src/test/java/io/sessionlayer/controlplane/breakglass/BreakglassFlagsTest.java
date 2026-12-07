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
	void bothFlagsAreRequiredVerificationIsNamedFirstAndAbsenceHasItsOwnReason() {
		assertThat(BreakglassResolutionService.refusal(0x05)).isNull();
		assertThat(BreakglassResolutionService.refusal(0xC5)).isNull();
		assertThat(BreakglassResolutionService.refusal(0x01)).isEqualTo("user_verification_missing");
		assertThat(BreakglassResolutionService.refusal(0x00)).isEqualTo("user_verification_missing");
		assertThat(BreakglassResolutionService.refusal(0xFA)).isEqualTo("user_verification_missing");
		assertThat(BreakglassResolutionService.refusal(0x04)).isEqualTo("user_presence_missing");
		// A Gateway that does not report the flags says nothing about the
		// authenticator: refused, under its own reason.
		assertThat(BreakglassResolutionService.refusal(null)).isEqualTo("flags_not_reported");
	}
}
