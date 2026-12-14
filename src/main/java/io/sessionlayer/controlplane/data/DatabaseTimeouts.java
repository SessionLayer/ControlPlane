package io.sessionlayer.controlplane.data;

import io.r2dbc.spi.R2dbcException;

/**
 * A statement Postgres ended at {@code statement_timeout} (SQLSTATE
 * {@code 57014}) or {@code lock_timeout} ({@code 55P03}). Both are transient
 * server conditions, not a fault in the request, and the request planes answer
 * them as a timeout.
 */
public final class DatabaseTimeouts {

	static final String QUERY_CANCELED = "57014";
	static final String LOCK_NOT_AVAILABLE = "55P03";

	private DatabaseTimeouts() {
	}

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
