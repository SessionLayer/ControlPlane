package io.sessionlayer.controlplane.ca.backend.vault;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(VaultSshProperties.class)
public class VaultSshConfiguration {

	/**
	 * Present whether or not the Vault backend is enabled: a Vault-backed
	 * user-facing CA adopted earlier stays trusted, and with no pattern configured
	 * its certificates resolve to nothing.
	 */
	@Bean
	public VaultUserCertIdentity vaultUserCertIdentity(VaultSshProperties properties) {
		return VaultUserCertIdentity.from(properties.getUserCert());
	}
}
