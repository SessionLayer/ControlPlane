package io.sessionlayer.controlplane.groups;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@EnableConfigurationProperties(GroupSnapshotProperties.class)
public class GroupsConfiguration {
}
