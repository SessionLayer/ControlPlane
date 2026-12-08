package io.sessionlayer.controlplane.usercert;

import io.sessionlayer.controlplane.ca.backend.external.ExternalCaProperties;
import io.sessionlayer.controlplane.ca.backend.vault.VaultSshProperties;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(ExternalCaProperties.class)
public class UserCertKeyIdConfiguration {

	/**
	 * Present whether or not the Vault backend is enabled: a Vault-backed
	 * user-facing CA adopted earlier stays trusted, and with no pattern configured
	 * its certificates resolve to nothing. An external CA needs no connection, so
	 * its mapping is always present.
	 */
	@Bean
	public UserCertKeyIds userCertKeyIds(VaultSshProperties vault, ExternalCaProperties external) {
		return new UserCertKeyIds(
				KeyIdMapping.of(KeyIdMapping.Source.VAULT, vault.getUserCert().getKeyIdPattern(),
						vault.getUserCert().getIdentityPrefix()),
				KeyIdMapping.of(KeyIdMapping.Source.EXTERNAL, external.getUserCert().getKeyIdPattern(),
						external.getUserCert().getIdentityPrefix()));
	}
}
