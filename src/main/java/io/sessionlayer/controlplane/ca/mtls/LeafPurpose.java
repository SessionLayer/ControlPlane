package io.sessionlayer.controlplane.ca.mtls;

/**
 * The role of an internal-mTLS leaf, which fixes its Extended Key Usage:
 * {@code serverAuth} (the CP's gRPC server), {@code clientAuth} (a Gateway's
 * identity) or {@code codeSigning} (the decision-context signer). Exactly one
 * EKU is stamped per leaf.
 */
public enum LeafPurpose {

	/**
	 * The CP's gRPC server certificate, and a Gateway's agent-facing listener
	 * certificate. A Gateway's {@link #CLIENT} leaf cannot serve TLS (one EKU per
	 * leaf), so it gets a separate serverAuth leaf and keypair from this same CA,
	 * whose anchor Agents already hold: no trust on first use.
	 */
	SERVER,

	CLIENT,

	CONTEXT_SIGNER
}
