package io.sessionlayer.controlplane.pin;

/**
 * The one place an automatic pin's identity is put in comparable form: the
 * identity a pin token is bound to, the identity an Authorize presents it with,
 * and the identity stored on the pin all pass through {@link #canonical}. It
 * compares identities exactly as the authorization path does, so an auto pin
 * can never name a principal the decision did not.
 */
public final class PinIdentities {

	private PinIdentities() {
	}

	public static String canonical(String identity) {
		return identity == null || identity.isBlank() ? null : identity;
	}
}
