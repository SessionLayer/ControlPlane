package io.sessionlayer.controlplane.ca.backend.vault;

/**
 * A Vault call that did not succeed. The {@link Kind} is what callers branch
 * on; the message is for an operator reading a log.
 *
 * <p>
 * The message may carry Vault's own {@code errors} text ("Unknown role",
 * "extensions [...] are not on allowed list"), because that is what tells an
 * operator which role setting is wrong. That text is untrusted: it is stripped
 * of control characters, capped in length, and has every credential this
 * process holds for Vault removed before it is kept, so a server - or anything
 * impersonating one - that echoes a request back cannot place a token or secret
 * id into a log line or an exception chain.
 */
public final class VaultSshException extends RuntimeException {

	public enum Kind {
		/** Connection refused, reset or otherwise failed before a response. */
		UNREACHABLE,
		/** No complete response within {@code sessionlayer.ca.vault.timeout}. */
		TIMEOUT,
		/** TLS handshake failed: an untrusted or mismatched server certificate. */
		TLS,
		/** HTTP 503: sealed, uninitialised, or a standby that does not forward. */
		UNAVAILABLE,
		/** HTTP 401/403: the token is missing, invalid, expired or lacks policy. */
		PERMISSION_DENIED,
		/** Any other 4xx: the request was refused (unknown role, policy check). */
		REJECTED,
		/** Any other 5xx. */
		SERVER_ERROR,
		/** A 3xx: redirects are never followed, the token must not travel. */
		REDIRECTED,
		/** A success status whose body is not the expected JSON shape. */
		MALFORMED_RESPONSE,
		/** A credential file could not be read. */
		CREDENTIALS_UNAVAILABLE
	}

	private final Kind kind;
	private final int status;

	VaultSshException(Kind kind, int status, String message) {
		super(message);
		this.kind = kind;
		this.status = status;
	}

	VaultSshException(Kind kind, int status, String message, Throwable cause) {
		super(message, cause);
		this.kind = kind;
		this.status = status;
	}

	public Kind kind() {
		return kind;
	}

	/** The HTTP status, or {@code -1} when there was no response. */
	public int status() {
		return status;
	}
}
