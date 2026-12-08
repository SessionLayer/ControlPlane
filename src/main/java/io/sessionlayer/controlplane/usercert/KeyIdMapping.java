package io.sessionlayer.controlplane.usercert;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import com.google.re2j.PatternSyntaxException;
import java.util.Locale;
import java.util.Set;

/**
 * Maps the key id of a user certificate from a CA whose key ids the Control
 * Plane does not choose - a Vault-backed user-facing CA, or a trust-only
 * external CA - to a SessionLayer identity. The key id is never taken verbatim.
 *
 * <p>
 * Such a CA puts whatever its own configuration says in the key id. Vault
 * derives it from the token that signed ({@code key_id_format}), which names
 * the auth mount ({@code oidc-alice@corp}, {@code userpass-bob}), or collapses
 * every holder of one AppRole into {@code approle}; step-ca writes the
 * provisioner's subject. So the operator configures, per {@link Source}, an
 * anchored pattern with exactly one capture group; the identity is the capture,
 * after an optional prefix. The pattern is the boundary deciding which of the
 * CA's subjects may become which SessionLayer identities. Vault's display name
 * is {@code <auth mount path>-<name>}, so a pattern that anchors only the mount
 * prefix ({@code ^oidc-(.+)$}) also admits any auth mount whose path merely
 * starts with it - an AppRole mounted at {@code auth/oidc-alice} signs as
 * {@code oidc-alice}. Anchor the identity's own shape as well, as in
 * {@code ^oidc-([^@\s]+@corp\.example)$}.
 *
 * <p>
 * Fails closed: no pattern configured, a key id that does not match, an empty
 * capture, or a generic identity - {@code approle}, {@code token},
 * {@code root}, or Vault's default {@code vault-...} key id - resolves to
 * nothing. The generic ids are refused for an external CA too, which may be a
 * Vault server the Control Plane does not sign through. RE2/J matches in linear
 * time, so a key id cannot make matching expensive.
 */
public final class KeyIdMapping {

	static final int MAX_PATTERN_LENGTH = 1024;
	static final int MAX_KEY_ID_LENGTH = 1024;
	static final int MAX_PREFIX_LENGTH = 64;

	private static final Set<String> GENERIC = Set.of("approle", "token", "root");

	/**
	 * Which CA backend the key ids come from: names the properties that configure
	 * the mapping and prefixes the refusal reasons written to the audit log.
	 */
	public enum Source {
		VAULT("vault", "sessionlayer.ca.vault.user-cert."), EXTERNAL("external", "sessionlayer.ca.external.user-cert.");

		private final String id;
		private final String properties;

		Source(String id, String properties) {
			this.id = id;
			this.properties = properties;
		}

		String patternProperty() {
			return properties + "key-id-pattern";
		}

		String prefixProperty() {
			return properties + "identity-prefix";
		}

		String reason(String suffix) {
			return id + "_key_id_" + suffix;
		}
	}

	private final Source source;
	private final Pattern pattern;
	private final String prefix;

	private KeyIdMapping(Source source, Pattern pattern, String prefix) {
		this.source = source;
		this.pattern = pattern;
		this.prefix = prefix;
	}

	/**
	 * The outcome of mapping one key id: an identity, or the reason there is none.
	 */
	public record Mapping(String identity, String refusal) {

		static Mapping refused(String reason) {
			return new Mapping(null, reason);
		}

		public boolean mapped() {
			return identity != null;
		}
	}

	/**
	 * Builds the mapping for {@code source}; a blank pattern configures none, so
	 * every key id resolves to nothing.
	 */
	public static KeyIdMapping of(Source source, String regex, String identityPrefix) {
		validate(source, regex, identityPrefix);
		return new KeyIdMapping(source, regex == null || regex.isBlank() ? null : compile(source, regex),
				identityPrefix == null ? "" : identityPrefix);
	}

	/**
	 * Validates the operator's settings for {@code source}, so a bad pattern or
	 * prefix fails the application context at startup rather than at the first
	 * certificate.
	 */
	public static void validate(Source source, String regex, String identityPrefix) {
		if (regex != null && !regex.isBlank()) {
			compile(source, regex);
		}
		String prefix = identityPrefix == null ? "" : identityPrefix;
		if (prefix.length() > MAX_PREFIX_LENGTH || prefix.chars().anyMatch(c -> c <= 0x20 || c == 0x7f)) {
			throw new IllegalStateException(source.prefixProperty() + " must be at most " + MAX_PREFIX_LENGTH
					+ " characters with no whitespace or control characters");
		}
	}

	/**
	 * Validates and compiles an operator's pattern: anchored with {@code ^...$},
	 * exactly one capture group, at most {@value #MAX_PATTERN_LENGTH} characters.
	 */
	static Pattern compile(Source source, String regex) {
		String property = source.patternProperty();
		if (regex.length() > MAX_PATTERN_LENGTH) {
			throw new IllegalStateException(property + " is longer than " + MAX_PATTERN_LENGTH + " characters");
		}
		if (!regex.startsWith("^") || !regex.endsWith("$") || regex.endsWith("\\$")) {
			throw new IllegalStateException(property + " must be anchored: start with ^ and end with $");
		}
		Pattern compiled;
		try {
			compiled = Pattern.compile(regex);
		} catch (PatternSyntaxException e) {
			throw new IllegalStateException(property + " is not a valid regular expression: " + e.getDescription());
		}
		if (compiled.groupCount() != 1) {
			throw new IllegalStateException(property + " must have exactly one capture group, the identity; it has "
					+ compiled.groupCount() + " (use (?:...) for any other grouping)");
		}
		return compiled;
	}

	public boolean configured() {
		return pattern != null;
	}

	/** The property an operator sets to configure this mapping. */
	public String patternProperty() {
		return source.patternProperty();
	}

	public Mapping map(String keyId) {
		if (pattern == null) {
			return Mapping.refused(source.reason("pattern_unset"));
		}
		if (keyId == null || keyId.isEmpty() || keyId.length() > MAX_KEY_ID_LENGTH) {
			return Mapping.refused(source.reason("unmapped"));
		}
		if (generic(keyId)) {
			return Mapping.refused(source.reason("generic"));
		}
		Matcher matcher = pattern.matcher(keyId);
		if (!matcher.matches()) {
			return Mapping.refused(source.reason("unmapped"));
		}
		String captured = matcher.group(1);
		if (captured == null || captured.isBlank()) {
			return Mapping.refused(source.reason("unmapped"));
		}
		if (generic(captured)) {
			return Mapping.refused(source.reason("generic"));
		}
		return new Mapping(prefix + captured, null);
	}

	/**
	 * A key id or capture that names no one: what every AppRole or bare token
	 * yields from {@code {{token_display_name}}}, and Vault's per-request default
	 * {@code vault-<display name>-<public key hash>}.
	 */
	private static boolean generic(String value) {
		String lowered = value.toLowerCase(Locale.ROOT);
		return GENERIC.contains(lowered) || lowered.startsWith("vault-");
	}
}
