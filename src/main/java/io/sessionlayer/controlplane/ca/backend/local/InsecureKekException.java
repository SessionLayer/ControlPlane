package io.sessionlayer.controlplane.ca.backend.local;

/**
 * The local-CA KEK is the built-in dev default. Its own type so
 * {@link KekFailureAnalyzer} can box it: wrapped in Spring's bean-creation
 * chain the explanation lands ~1500 characters into the message, where an
 * operator reading {@code kubectl logs} on a crash-looping pod won't find it.
 */
public class InsecureKekException extends IllegalStateException {

	private static final long serialVersionUID = 1L;

	public InsecureKekException(String message) {
		super(message);
	}
}
