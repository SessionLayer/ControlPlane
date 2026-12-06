package io.sessionlayer.controlplane.data;

/**
 * The runtime database role's password is the one this project ships for
 * development. Its own type so {@link InsecureDatabasePasswordFailureAnalyzer}
 * can turn it into a boxed startup failure.
 */
public class InsecureDatabasePasswordException extends IllegalStateException {

	private static final long serialVersionUID = 1L;

	public InsecureDatabasePasswordException(String message) {
		super(message);
	}
}
