package io.sessionlayer.controlplane.machine;

import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "sessionlayer.machine")
public class MachineTokenProperties {

	private String issuer = "sessionlayer://cp";

	private String audience = "sessionlayer-cp-api";

	private Duration tokenTtl = Duration.ofMinutes(5);

	private Duration clockSkew = Duration.ofSeconds(30);

	private Duration maxAssertionAge = Duration.ofMinutes(5);

	public String getIssuer() {
		return issuer;
	}

	/**
	 * Whether the issuer is an RFC 8414 issuer identifier: an {@code https} URL
	 * with a host and no path, query or fragment. Only then can the Control Plane
	 * publish authorization server metadata and accept a {@code private_key_jwt}
	 * assertion, whose audience must be exactly this value (RFC 7523 as updated by
	 * RFC 10070).
	 */
	public boolean hasHttpsIssuer() {
		if (issuer == null) {
			return false;
		}
		try {
			URI uri = new URI(issuer);
			return "https".equals(uri.getScheme()) && uri.getHost() != null && uri.getRawUserInfo() == null
					&& (uri.getRawPath() == null || uri.getRawPath().isEmpty()) && uri.getRawQuery() == null
					&& uri.getRawFragment() == null;
		} catch (URISyntaxException malformed) {
			return false;
		}
	}

	public void setIssuer(String issuer) {
		this.issuer = issuer;
	}

	public String getAudience() {
		return audience;
	}

	public void setAudience(String audience) {
		this.audience = audience;
	}

	public Duration getTokenTtl() {
		return tokenTtl;
	}

	public void setTokenTtl(Duration tokenTtl) {
		this.tokenTtl = tokenTtl;
	}

	public Duration getClockSkew() {
		return clockSkew;
	}

	public void setClockSkew(Duration clockSkew) {
		this.clockSkew = clockSkew;
	}

	public Duration getMaxAssertionAge() {
		return maxAssertionAge;
	}

	public void setMaxAssertionAge(Duration maxAssertionAge) {
		this.maxAssertionAge = maxAssertionAge;
	}
}
