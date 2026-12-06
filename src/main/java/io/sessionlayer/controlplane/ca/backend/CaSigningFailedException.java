package io.sessionlayer.controlplane.ca.backend;

import java.io.IOException;
import java.util.concurrent.TimeoutException;

/**
 * A {@link SignerBackend} could not produce a signature. The interface already
 * requires implementations to throw rather than return a wrong or empty
 * signature; this gives that requirement a type, so the signing path can audit
 * and report a backend failure without knowing which backend failed.
 *
 * <p>
 * Distinct from a missing signer: that means no CA of the kind is usable at
 * all, whereas this means the CA exists and either could not be reached or
 * refused. The two carry different reasons in the audit trail because they send
 * an operator to different places.
 *
 * <p>
 * {@link #retryable()} separates the two outcomes of reaching for a key
 * service. A backend that is sealed, unreachable, timing out, failing TLS or
 * answering 5xx/throttled is a transient outage: the caller should fail over or
 * retry, exactly as for an absent signer. A backend that answered and refused -
 * a policy denial, a disabled key, a certificate or signature that fails the
 * Control Plane's checks - is not; retrying elsewhere yields the same refusal.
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

	/** Whether the failure is a transient outage worth failing over or retrying. */
	public boolean retryable() {
		return retryable;
	}

	/**
	 * Whether {@code failure} or anything in its cause chain is a transport-level
	 * failure: an I/O error (refused, reset, TLS, timeout) or a timeout. The
	 * key-service SDKs wrap these in their own exception types, so the chain is
	 * what tells "never got an answer" from "got a refusal".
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
