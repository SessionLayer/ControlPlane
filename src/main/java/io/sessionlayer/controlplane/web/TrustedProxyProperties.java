package io.sessionlayer.controlplane.web;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "sessionlayer.web")
public class TrustedProxyProperties {

	/**
	 * CIDRs of the reverse proxies (L7 load balancer, ingress) allowed to state the
	 * client address in {@code X-Forwarded-For}. Empty, the default, trusts no
	 * proxy: forwarding headers are stripped and every request is keyed by its TCP
	 * peer. Write a single proxy as {@code /32} or {@code /128}.
	 */
	private List<String> trustedProxies = List.of();

	public List<String> getTrustedProxies() {
		return trustedProxies;
	}

	public void setTrustedProxies(List<String> trustedProxies) {
		this.trustedProxies = trustedProxies;
	}
}
