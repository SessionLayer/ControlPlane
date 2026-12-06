package io.sessionlayer.controlplane.platform;

/**
 * A platform-RBAC decision was taken but its {@code platform.authz} audit
 * record could not be written, so the decision is not acted on. It is a
 * server-side fault, never an authorization refusal: a caller that turns other
 * authorization errors into a deny must let this one through as an error.
 */
public class DecisionNotAuditedException extends RuntimeException {

	public DecisionNotAuditedException(Throwable cause) {
		super("platform authorization decision could not be audited", cause);
	}
}
