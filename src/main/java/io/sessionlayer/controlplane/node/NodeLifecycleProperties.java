package io.sessionlayer.controlplane.node;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "sessionlayer.node")
public class NodeLifecycleProperties {

	/**
	 * When on, a newly registered agentless node starts {@code pending} and is
	 * excluded from targeting until activated. Default OFF: a pure-API flow
	 * (autoscaler / config-mgmt) activates immediately.
	 */
	private boolean enrollmentApprovalRequired = false;

	public boolean isEnrollmentApprovalRequired() {
		return enrollmentApprovalRequired;
	}

	public void setEnrollmentApprovalRequired(boolean enrollmentApprovalRequired) {
		this.enrollmentApprovalRequired = enrollmentApprovalRequired;
	}
}
