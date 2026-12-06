package io.sessionlayer.controlplane.auth;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "sessionlayer.auth")
public class AuthProperties {

	private int otpEntropyBytes = 16;

	private final RateLimit otpVerify = new RateLimit(5, Duration.ofMinutes(1));
	private final RateLimit tokenEndpoint = new RateLimit(30, Duration.ofMinutes(1));
	private final RateLimit devicePoll = new RateLimit(60, Duration.ofMinutes(1));
	/**
	 * User codes entered on the verification page, per client address (an IPv6
	 * client per /64). Each try is a guess at a 40-bit code, so this is far below
	 * the poll limit a Gateway needs.
	 */
	private final RateLimit codeEntry = new RateLimit(10, Duration.ofMinutes(1));

	public int getOtpEntropyBytes() {
		return otpEntropyBytes;
	}

	public void setOtpEntropyBytes(int otpEntropyBytes) {
		this.otpEntropyBytes = otpEntropyBytes;
	}

	public RateLimit getOtpVerify() {
		return otpVerify;
	}

	public RateLimit getTokenEndpoint() {
		return tokenEndpoint;
	}

	public RateLimit getDevicePoll() {
		return devicePoll;
	}

	public RateLimit getCodeEntry() {
		return codeEntry;
	}

	public static class RateLimit {
		private int max;
		private Duration window;

		public RateLimit() {
		}

		RateLimit(int max, Duration window) {
			this.max = max;
			this.window = window;
		}

		public int getMax() {
			return max;
		}

		public void setMax(int max) {
			this.max = max;
		}

		public Duration getWindow() {
			return window;
		}

		public void setWindow(Duration window) {
			this.window = window;
		}
	}
}
