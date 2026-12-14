package io.sessionlayer.controlplane.data;

/**
 * Its own type so {@link InsecureDatabasePasswordFailureAnalyzer} can box it.
 */
public class InsecureDatabasePasswordException extends IllegalStateException {

	private static final long serialVersionUID = 1L;

	public InsecureDatabasePasswordException(String message) {
		super(message);
	}
}
