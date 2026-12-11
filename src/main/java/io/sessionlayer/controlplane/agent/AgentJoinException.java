package io.sessionlayer.controlplane.agent;

import io.sessionlayer.controlplane.grpc.v1.AgentIdentityRefusalReason;

public class AgentJoinException extends RuntimeException {

	/**
	 * {@code UNAVAILABLE} is not a refusal: the Control Plane could not check the
	 * proof (the OIDC-join issuer's keys could not be fetched), and the Agent
	 * retries.
	 */
	public enum Reason {
		UNAUTHENTICATED, PERMISSION_DENIED, FAILED_PRECONDITION, INVALID_ARGUMENT, UNAVAILABLE
	}

	private final Reason reason;
	private final AgentIdentityRefusalReason refusal;

	public AgentJoinException(Reason reason, String publicMessage) {
		this(reason, publicMessage, null);
	}

	/**
	 * A refusal the Agent has to act on, not just report: {@code refusal} reaches
	 * it as the {@code AgentIdentityRefusal} trailer (agent.proto). Only a refusal
	 * whose reason the contract defines may carry one.
	 */
	public AgentJoinException(Reason reason, String publicMessage, AgentIdentityRefusalReason refusal) {
		super(publicMessage);
		this.reason = reason;
		this.refusal = refusal;
	}

	public Reason reason() {
		return reason;
	}

	/** The reason the Agent acts on, or null for a refusal that carries none. */
	public AgentIdentityRefusalReason refusal() {
		return refusal;
	}
}
