package io.sessionlayer.controlplane.pin;

import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Automatic pinning ({@code sessionlayer.pins.*}).
 *
 * <ul>
 * <li><b>auto-pin-max-ttl</b> - the longest an automatic pin lives. Each one
 * expires at the earlier of its decision's grant expiry and this cap. It may
 * not exceed {@code sessionlayer.authz.max-grant-ttl}, the authorization
 * horizon of the login that minted it: the Control Plane refuses to start
 * otherwise. Default 1h.</li>
 * </ul>
 */
@ConfigurationProperties(prefix = "sessionlayer.pins")
public class PinProperties {

	private Duration autoPinMaxTtl = Duration.ofHours(1);

	public Duration getAutoPinMaxTtl() {
		return autoPinMaxTtl;
	}

	public void setAutoPinMaxTtl(Duration autoPinMaxTtl) {
		this.autoPinMaxTtl = autoPinMaxTtl;
	}
}
