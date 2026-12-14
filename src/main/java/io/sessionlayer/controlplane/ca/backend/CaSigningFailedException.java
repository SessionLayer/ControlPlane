package io.sessionlayer.controlplane.ca.backend;

import java.io.IOException;
import java.util.concurrent.TimeoutException;

/**
 * A {@link SignerBackend} could not produce a signature. Gives the interface's
 * fail-closed requirement a type, so the signing path can audit a backend
 * failure without knowing which backend failed.
 *
 * <p>
 * Distinct from a missing signer (no usable CA of the kind): here the CA exists
 * but could not be reached or refused. The audit trail records them with
 * different reasons because they send an operator to different places.
 *
 * <p>
 * {@link #retryable()}: a sealed, unreachable, timing-out, TLS-failing or
 * 5xx/throttled backend is a transient outage, so the caller fails over or
 * retries as for an absent signer. A backend that answered and refused (policy
 * denial, disabled key, a certificate or signature failing the Control Plane's
 * checks) is not retryable; elsewhere yields the same refusal.
 *
 * <p>
 * Subclasses MUST keep their message free of anything a key service returned -
 * the message reaches error surfaces, the cause does not.
 */
public class CaSigningFailedException extends RuntimeException {

	private final boolean retryable;

	protected CaSigningFailedException(String message) {
		this(message, false);
	}

	protected CaSigningFailedException(String message, boolean retryable) {
		super(message);
		this.retryable = retryable;
	}

	protected CaSigningFailedException(String message, Throwable cause) {
		this(message, cause, false);
	}

	protected CaSigningFailedException(String message, Throwable cause, boolean retryable) {
		super(message, cause);
		this.retryable = retryable;
	}

	public boolean retryable() {
		return retryable;
	}

	/**
	 * Whether the cause chain holds an I/O error or timeout. The key-service SDKs
	 * wrap these in their own types; the chain is what tells "never got an answer"
	 * from "got a refusal".
	 */
	protected static boolean transportFailure(Throwable failure) {
		for (Throwable t = failure; t != null; t = t.getCause()) {
			if (t instanceof IOException || t instanceof TimeoutException) {
				return true;
			}
			if (t.getCause() == t) {
				break;
			}
		}
		return false;
	}
}
