package io.sessionlayer.controlplane.pin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.Base64;
import org.junit.jupiter.api.Test;

class AutoPinServiceTest {

	// Guard 3: the cap has a default, may never exceed the authorization horizon
	// of the login that mints the pin, and a value above it is refused at startup.
	@Test
	void theShippedCapIsOneHourAndFitsTheDefaultGrantHorizon() {
		Duration cap = new PinProperties().getAutoPinMaxTtl();

		assertThat(cap).isEqualTo(Duration.ofHours(1));
		assertThat(AutoPinService.validatedCap(cap, Duration.ofHours(1))).isEqualTo(cap);
	}

	@Test
	void aCapAboveTheMaxGrantTtlRefusesToStart() {
		assertThatThrownBy(() -> AutoPinService.validatedCap(Duration.ofHours(2), Duration.ofHours(1)))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("sessionlayer.pins.auto-pin-max-ttl")
				.hasMessageContaining("sessionlayer.authz.max-grant-ttl");
	}

	@Test
	void aZeroOrNegativeCapRefusesToStart() {
		assertThatThrownBy(() -> AutoPinService.validatedCap(Duration.ZERO, Duration.ofHours(1)))
				.isInstanceOf(IllegalStateException.class);
		assertThatThrownBy(() -> AutoPinService.validatedCap(Duration.ofSeconds(-1), Duration.ofHours(1)))
				.isInstanceOf(IllegalStateException.class);
	}

	@Test
	void onlyACanonicalOpenSshSha256FingerprintIsWellFormed() {
		String good = "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(new byte[32]);
		assertThat(AutoPinService.wellFormedFingerprint(good)).isTrue();

		assertThat(AutoPinService.wellFormedFingerprint(null)).isFalse();
		assertThat(AutoPinService.wellFormedFingerprint(good + "=")).isFalse();
		assertThat(AutoPinService.wellFormedFingerprint(good.toLowerCase())).isFalse();
		assertThat(AutoPinService.wellFormedFingerprint("MD5:" + good.substring(7))).isFalse();
		assertThat(AutoPinService.wellFormedFingerprint(" " + good)).isFalse();
		// 43 characters carry 258 bits; a non-zero tail is not a 32-byte encoding.
		assertThat(AutoPinService.wellFormedFingerprint("SHA256:" + "A".repeat(42) + "B")).isFalse();
		assertThat(AutoPinService.wellFormedFingerprint("SHA256:" + "A".repeat(42) + "-")).isFalse();
	}

	@Test
	void thePinSourceIsTheAddressAsASlash32OrItsSlash64() {
		assertThat(AutoPinService.sourcePrefix(AutoPinService.ipLiteral("203.0.113.7"))).isEqualTo("203.0.113.7/32");
		assertThat(AutoPinService.sourcePrefix(AutoPinService.ipLiteral("2001:db8:41:7:aa:bb:cc:dd")))
				.isEqualTo("2001:db8:41:7:0:0:0:0/64");
		assertThat(AutoPinService.sourcePrefix(AutoPinService.ipLiteral("::ffff:203.0.113.7")))
				.isEqualTo("203.0.113.7/32");
	}

	@Test
	void onlyALiteralAddressIsAccepted() {
		assertThat(AutoPinService.ipLiteral("cp.example.com")).isNull();
		assertThat(AutoPinService.ipLiteral("")).isNull();
		assertThat(AutoPinService.ipLiteral(null)).isNull();
		assertThat(AutoPinService.ipLiteral("fe80::1%eth0")).isNull();
		assertThat(AutoPinService.ipLiteral("10.0.0.0/8")).isNull();
	}
}
