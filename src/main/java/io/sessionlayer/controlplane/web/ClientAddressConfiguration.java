package io.sessionlayer.controlplane.web;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.web.server.adapter.ForwardedHeaderTransformer;
import org.springframework.web.server.adapter.WebHttpHandlerBuilder;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(TrustedProxyProperties.class)
class ClientAddressConfiguration {

	private static final Logger LOG = LoggerFactory.getLogger(ClientAddressConfiguration.class);

	static final String STRATEGY_PROPERTY = "server.forward-headers-strategy";

	@Bean
	ClientAddressResolver clientAddressResolver(TrustedProxyProperties properties, Environment environment) {
		refuseNativeForwarding(environment);
		ClientAddressResolver resolver = new ClientAddressResolver(properties.getTrustedProxies());
		if (resolver.trustedProxies().isEmpty()) {
			LOG.info("No trusted proxies (sessionlayer.web.trusted-proxies): forwarding headers are ignored and each"
					+ " request is keyed by its TCP peer. Behind a load balancer, list its CIDRs there.");
		} else {
			LOG.info("Client addresses are taken from X-Forwarded-For only when the peer is in {}",
					resolver.trustedProxies());
		}
		return resolver;
	}

	/**
	 * Under the well-known name, so {@link WebHttpHandlerBuilder} installs this one
	 * and Boot's own {@code framework} transformer (a
	 * {@code @ConditionalOnMissingBean}) never registers, whatever
	 * {@value #STRATEGY_PROPERTY} says.
	 */
	@Bean(name = WebHttpHandlerBuilder.FORWARDED_HEADER_TRANSFORMER_BEAN_NAME)
	ForwardedHeaderTransformer forwardedHeaderTransformer(ClientAddressResolver resolver) {
		return new TrustedProxyForwardedHeaderTransformer(resolver);
	}

	/**
	 * {@code native} makes Reactor Netty rewrite the peer address from the headers
	 * of ANY peer before this application sees the request, so the trusted-proxy
	 * check would be made against an address the client chose. Unset is refused
	 * too: Boot then picks {@code native} by itself on Kubernetes and other cloud
	 * platforms. {@code none} (shipped) and {@code framework} both leave the
	 * headers to {@link TrustedProxyForwardedHeaderTransformer}.
	 */
	static void refuseNativeForwarding(Environment environment) {
		String strategy = environment.getProperty(STRATEGY_PROPERTY);
		String normalized = strategy == null ? "" : strategy.trim().toLowerCase(java.util.Locale.ROOT);
		if (!normalized.equals("none") && !normalized.equals("framework")) {
			throw new IllegalStateException(STRATEGY_PROPERTY + " must be 'none' (was '" + strategy
					+ "'): the Control Plane reads forwarding headers itself, and only from the proxies"
					+ " listed in sessionlayer.web.trusted-proxies");
		}
	}
}
