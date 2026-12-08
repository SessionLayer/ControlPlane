package io.sessionlayer.controlplane.gateway;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(ProxyJumpProperties.class)
public class ProxyJumpConfiguration {
}
