package io.sessionlayer.controlplane.ca.backend.vault;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(VaultSshProperties.class)
public class VaultSshConfiguration {
}
