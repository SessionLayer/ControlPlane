package io.sessionlayer.controlplane.authz;

import java.text.Normalizer;
import java.util.Locale;

/**
 * The canonical form of a user identity. An email-shaped identity (one with an
 * {@code @}) is Unicode NFC and lower case, so {@code Mallory@Corp.example} and
 * {@code mallory@corp.example} are one principal: a lock, a deny rule or a
 * session limit written for one cannot be stepped around with the other.
 * Anything else - a {@code sub}, an object id, a service-account name - is
 * compared exactly, because those are opaque and their case can carry meaning.
 *
 * <p>
 * Only case and Unicode composition are folded. Provider-specific aliases such
 * as {@code +tags} or Gmail's dots are distinct identities; a deployment that
 * needs a stable key per person should use {@code identity-claim=sub}.
 */
public final class Identities {

	private Identities() {
	}

	public static String canonical(String identity) {
		if (identity == null || identity.indexOf('@') < 0) {
			return identity;
		}
		// Lower-casing can decompose (U+0130 becomes i + U+0307), so compose again.
		String composed = Normalizer.normalize(identity, Normalizer.Form.NFC);
		return Normalizer.normalize(composed.toLowerCase(Locale.ROOT), Normalizer.Form.NFC);
	}

	public static boolean same(String a, String b) {
		return a != null && b != null && canonical(a).equals(canonical(b));
	}
}
