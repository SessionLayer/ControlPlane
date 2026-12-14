package io.sessionlayer.controlplane.config;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * The version is filtered from the Maven project version into
 * {@code application.version} at package time. Shared by the gRPC
 * {@code Handshake} service and REST {@code /v1/version} so they report one
 * identity.
 */
@Component
public class ComponentDescriptor {

	public static final String NAME = "SessionLayer Control Plane";

	private final String version;

	public ComponentDescriptor(@Value("${application.version:0.0.0}") String version) {
		this.version = version;
	}

	public String name() {
		return NAME;
	}

	public String version() {
		return version;
	}
}
