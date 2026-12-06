package io.sessionlayer.controlplane.pin;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(PinProperties.class)
class PinConfiguration {
}
