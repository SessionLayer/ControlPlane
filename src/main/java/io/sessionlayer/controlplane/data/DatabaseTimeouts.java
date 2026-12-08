package io.sessionlayer.controlplane.data;

import io.r2dbc.spi.R2dbcException;

/**
 * Recognises a statement Postgres ended at one of the bounds of
 * {@link DatabaseTimeoutProperties}: {@code statement_timeout} (SQLSTATE
 * {@code 57014}) or {@code lock_timeout} ({@code 55P03}). Both are a transient
 * server condition, not a fault in the request, and the request planes answer
 * them as a timeout.
 */
public final class DatabaseTimeouts {

	static final String QUERY_CANCELED = "57014";
	static final String LOCK_NOT_AVAILABLE = "55P03";

	private DatabaseTimeouts() {
	}

	/** Whether the error, or any of its causes, is such a statement. */
	public static boolean isTimeout(Throwable error) {
		for (Throwable cause = error; cause != null; cause = cause.getCause() == cause ? null : cause.getCause()) {
			if (cause instanceof R2dbcException r2dbc) {
				String state = r2dbc.getSqlState();
				if (QUERY_CANCELED.equals(state) || LOCK_NOT_AVAILABLE.equals(state)) {
					return true;
				}
			}
		}
		return false;
	}
}
