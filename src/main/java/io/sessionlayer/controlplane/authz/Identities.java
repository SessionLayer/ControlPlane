package io.sessionlayer.controlplane.authz;

import java.text.Normalizer;
import java.util.Locale;

/**
 * How principals are named.
 *
 * <p>
 * <b>Namespaces.</b> A service account's principal is {@code sa:<name>}, and no
 * other principal may start with {@code sa:}. A service account named
 * {@code admin@corp.example} is therefore {@code sa:admin@corp.example} and is
 * never the person {@code admin@corp.example}: it holds none of that person's
 * role bindings, whatever spelling it was given.
 *
 * <p>
 * <b>Email identities.</b> With {@code identity-claim=email} an IdP-asserted
 * address names a principal only if every code point is one an identifier may
 * carry, following the PRECIS IdentifierClass (RFC 8264 §9.1): printable ASCII,
 * or a letter, digit or combining mark that compatibility normalization leaves
 * unchanged. Anything else is refused, never folded. U+212A KELVIN SIGN
 * lower-cases to ASCII {@code k}, so folding it would make
 * {@code Kate@corp.example} the principal of {@code kate@corp.example}. An
 * accepted address is case-folded ({@link Locale#ROOT}) and NFC-composed by
 * {@link #fold}, so a lock, deny rule or limit written for one spelling holds
 * for every other. Only case and composition are folded: provider aliases
 * ({@code +tags}, Gmail's dots), a Unicode domain and its {@code xn--} form are
 * different strings and different principals; {@code identity-claim=sub} is the
 * strict choice. Which comparisons fold is {@link IdentityMatching}'s decision.
 */
public final class Identities {

	public static final String SERVICE_ACCOUNT_PREFIX = "sa:";

	private Identities() {
	}

	public static String serviceAccount(String name) {
		return SERVICE_ACCOUNT_PREFIX + name;
	}

	/** Whether the value is in the service-account namespace (any case). */
	public static boolean isReserved(String identity) {
		return identity != null
				&& identity.regionMatches(true, 0, SERVICE_ACCOUNT_PREFIX, 0, SERVICE_ACCOUNT_PREFIX.length());
	}

	/**
	 * Whether an email may name a principal: not reserved, exactly one {@code @}
	 * with something on both sides, no trailing dot on the domain, and every code
	 * point allowed (see the class comment).
	 */
	public static boolean isAcceptableEmail(String email) {
		if (email == null || isReserved(email)) {
			return false;
		}
		int at = email.indexOf('@');
		if (at <= 0 || at != email.lastIndexOf('@') || at == email.length() - 1 || email.endsWith(".")) {
			return false;
		}
		for (int i = 0; i < email.length();) {
			int cp = email.codePointAt(i);
			if (!isIdentifierCodePoint(cp)) {
				return false;
			}
			i += Character.charCount(cp);
		}
		return true;
	}

	/**
	 * Whether every code point of a non-empty value is one an identifier may hold
	 * (see the class comment): no space, control, format, bidi or compatibility
	 * code point, whatever the value's shape.
	 */
	public static boolean isIdentifier(String value) {
		if (value == null || value.isEmpty()) {
			return false;
		}
		for (int i = 0; i < value.length();) {
			int cp = value.codePointAt(i);
			if (!isIdentifierCodePoint(cp)) {
				return false;
			}
			i += Character.charCount(cp);
		}
		return true;
	}

	private static boolean isIdentifierCodePoint(int cp) {
		if (cp < 0x80) {
			return cp > 0x20 && cp < 0x7F;
		}
		boolean letterDigitOrMark = switch (Character.getType(cp)) {
			case Character.LOWERCASE_LETTER, Character.UPPERCASE_LETTER, Character.OTHER_LETTER,
					Character.MODIFIER_LETTER, Character.DECIMAL_DIGIT_NUMBER, Character.NON_SPACING_MARK,
					Character.COMBINING_SPACING_MARK ->
				true;
			default -> false;
		};
		if (!letterDigitOrMark) {
			return false;
		}
		// HasCompat (RFC 8264 §9.17): a code point compatibility normalization changes,
		// such as U+212A, U+212B, U+2126 or a full-width letter, is disallowed.
		String single = Character.toString(cp);
		return single.equals(Normalizer.normalize(single, Normalizer.Form.NFKC));
	}

	/**
	 * The service-account prefix in its one spelling, {@code sa:}; the account name
	 * after it is kept exactly. Anything else is returned as is.
	 */
	public static String namespaced(String identity) {
		if (!isReserved(identity) || identity.startsWith(SERVICE_ACCOUNT_PREFIX)) {
			return identity;
		}
		return SERVICE_ACCOUNT_PREFIX + identity.substring(SERVICE_ACCOUNT_PREFIX.length());
	}

	/**
	 * The one spelling of an email-shaped identity: lower case and NFC. In the
	 * service-account namespace only the prefix is normalized
	 * ({@link #namespaced}); a value without {@code @} is returned as is.
	 */
	public static String fold(String identity) {
		if (isReserved(identity)) {
			return namespaced(identity);
		}
		if (identity == null || identity.indexOf('@') < 0) {
			return identity;
		}
		// Lower-casing can decompose (U+0130 becomes i + U+0307), so compose again.
		String composed = Normalizer.normalize(identity, Normalizer.Form.NFC);
		return Normalizer.normalize(composed.toLowerCase(Locale.ROOT), Normalizer.Form.NFC);
	}
}
