package io.sessionlayer.controlplane.ca.backend.vault;

/**
 * A Vault call that did not succeed. The {@link Kind} is what callers branch
 * on; the message is for an operator reading a log.
 *
 * <p>
 * The message may carry Vault's own {@code errors} text ("Unknown role",
 * "extensions [...] are not on allowed list"), which tells an operator which
 * role setting is wrong. It is untrusted: stripped of control characters,
 * length-capped, and scrubbed of every Vault credential this process holds, so
 * a server (or impostor) echoing a request back cannot put a token or secret id
 * into a log line or exception chain.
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
