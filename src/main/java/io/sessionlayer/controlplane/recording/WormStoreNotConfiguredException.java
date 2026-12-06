package io.sessionlayer.controlplane.recording;

/**
 * The WORM recording store is not configured for production: no endpoint, or a
 * published credential. Its own type so
 * {@link WormStoreNotConfiguredFailureAnalyzer} can turn it into a boxed
 * startup failure.
 */
public class WormStoreNotConfiguredException extends IllegalStateException {

	private static final long serialVersionUID = 1L;

	public WormStoreNotConfiguredException(String message) {
		super(message);
	}
}
