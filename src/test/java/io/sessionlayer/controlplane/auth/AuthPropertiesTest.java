package io.sessionlayer.controlplane.auth;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

/**
 * FR-AUTH-9: an OTP carries at least 128 bits of entropy. A lower
 * {@code sessionlayer.auth.otp-entropy-bytes} refuses to start, naming the
 * property, instead of minting guessable one-time passwords.
 */
class AuthPropertiesTest {

	private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
			.withUserConfiguration(Bound.class);

	@Test
	void theDefaultIsTheFloor() {
		contextRunner.run(context -> assertThat(context).hasNotFailed().getBean(AuthProperties.class)
				.extracting(AuthProperties::getOtpEntropyBytes).isEqualTo(16));
	}

	@Test
	void sixteenBytesAndAboveStart() {
		contextRunner.withPropertyValues("sessionlayer.auth.otp-entropy-bytes=16")
				.run(context -> assertThat(context).hasNotFailed());
		contextRunner.withPropertyValues("sessionlayer.auth.otp-entropy-bytes=32")
				.run(context -> assertThat(context).hasNotFailed().getBean(AuthProperties.class)
						.extracting(AuthProperties::getOtpEntropyBytes).isEqualTo(32));
	}

	@Test
	void fewerThanSixteenBytesRefusesToStart() {
		contextRunner.withPropertyValues("sessionlayer.auth.otp-entropy-bytes=15")
				.run(context -> assertThat(context).hasFailed().getFailure().rootCause()
						.isInstanceOf(IllegalStateException.class)
						.hasMessageContaining("sessionlayer.auth.otp-entropy-bytes=15").hasMessageContaining("16"));
	}

	@Test
	void aZeroOrNegativeEntropyRefusesToStart() {
		contextRunner.withPropertyValues("sessionlayer.auth.otp-entropy-bytes=0")
				.run(context -> assertThat(context).hasFailed());
		contextRunner.withPropertyValues("sessionlayer.auth.otp-entropy-bytes=-4")
				.run(context -> assertThat(context).hasFailed());
	}

	@Configuration(proxyBeanMethods = false)
	@EnableConfigurationProperties(AuthProperties.class)
	static class Bound {
	}
}
