package io.sessionlayer.controlplane.authz;

import io.sessionlayer.controlplane.oidc.OidcProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties({AuthzProperties.class, LockFeedProperties.class, SessionLimitProperties.class})
public class AuthzConfiguration {

	@Bean
	IdentityMatching identityMatching(OidcProperties oidc) {
		return IdentityMatching.forIdentityClaim(oidc.getIdentityClaim());
	}
}
