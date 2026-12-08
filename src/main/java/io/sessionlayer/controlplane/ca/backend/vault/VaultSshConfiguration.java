package io.sessionlayer.controlplane.ca.backend.vault;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(VaultSshProperties.class)
public class VaultSshConfiguration {

	// The key-id mapping for a Vault-backed user CA is built with the external
	// CA's, in UserCertKeyIdConfiguration: both are present whether or not the
	// Vault backend is enabled.
}
