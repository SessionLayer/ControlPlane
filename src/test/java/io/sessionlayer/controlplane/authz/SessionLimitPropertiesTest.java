package io.sessionlayer.controlplane.authz;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class SessionLimitPropertiesTest {

	@Test
	void unsetKnobsPinNothing() {
		SessionLimitProperties properties = new SessionLimitProperties();

		properties.applyFloors();

		assertThat(properties.getDefaultMaxConcurrent()).isNull();
		assertThat(properties.getDefaultMaxSessionSeconds()).isNull();
		assertThat(properties.getDefaultIdleTimeoutSeconds()).isNull();
	}

	// "No maximum" is a cleared column, signed as an absent deadline; a configured
	// 0 would
	// otherwise reach the column CHECK mid-bootstrap.
	@Test
	void aPinnedZeroOrNegativeIsRefusedAtStartup() {
		SessionLimitProperties zeroDuration = new SessionLimitProperties();
		zeroDuration.setDefaultMaxSessionSeconds(0);
		assertThatThrownBy(zeroDuration::applyFloors).isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("sessionlayer.session-limits.default-max-session-seconds=0");

		SessionLimitProperties negativeCap = new SessionLimitProperties();
		negativeCap.setDefaultMaxConcurrent(-1);
		assertThatThrownBy(negativeCap::applyFloors).isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("sessionlayer.session-limits.default-max-concurrent=-1");

		SessionLimitProperties zeroIdle = new SessionLimitProperties();
		zeroIdle.setDefaultIdleTimeoutSeconds(0);
		assertThatThrownBy(zeroIdle::applyFloors).isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("sessionlayer.session-limits.default-idle-timeout-seconds=0");
	}

	@Test
	void aPositivePinIsKept() {
		SessionLimitProperties properties = new SessionLimitProperties();
		properties.setDefaultMaxSessionSeconds(1);

		properties.applyFloors();

		assertThat(properties.getDefaultMaxSessionSeconds()).isEqualTo(1);
	}
}
