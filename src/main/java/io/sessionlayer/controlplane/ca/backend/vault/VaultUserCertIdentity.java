package io.sessionlayer.controlplane.ca.backend.vault;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import com.google.re2j.PatternSyntaxException;
import java.util.Locale;
import java.util.Set;

/**
 * Maps the key id of a user certificate issued by a Vault-backed user-facing CA
 * to a SessionLayer identity. The key id is never taken verbatim.
 *
 * <p>
 * Users sign their own certificates in Vault, and Vault derives the key id from
 * the token that signed ({@code key_id_format}), which names the auth mount
 * ({@code oidc-alice@corp}, {@code userpass-bob}), or collapses every holder of
 * one AppRole into {@code approle}. So the operator configures
 * ({@code sessionlayer.ca.vault.user-cert.key-id-pattern}) an anchored pattern
 * with exactly one capture group; the identity is the capture, after an
 * optional prefix ({@code user-cert.identity-prefix}). The pattern is the
 * boundary deciding which Vault auth methods may become which SessionLayer
 * identities. Vault's display name is {@code <auth mount path>-<name>}, so a
 * pattern that anchors only the mount prefix ({@code ^oidc-(.+)$}) also admits
 * any auth mount whose path merely starts with it - an AppRole mounted at
 * {@code auth/oidc-alice} signs as {@code oidc-alice}. Anchor the identity's
 * own shape as well, as in {@code ^oidc-([^@\s]+@corp\.example)$}, and let only
 * the intended auth method's policy sign on the user-facing role.
 *
 * <p>
 * Fails closed: no pattern configured, a key id that does not match, an empty
 * capture, or a generic identity - {@code approle}, {@code token},
 * {@code root}, or Vault's default {@code vault-...} key id - resolves to
 * nothing. RE2/J matches in linear time, so a key id cannot make matching
 * expensive.
 */
public final class VaultUserCertIdentity {

	static final int MAX_PATTERN_LENGTH = 1024;
	static final int MAX_KEY_ID_LENGTH = 1024;

	private static final Set<String> GENERIC = Set.of("approle", "token", "root");

	private final Pattern pattern;
	private final String prefix;

	private VaultUserCertIdentity(Pattern pattern, String prefix) {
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

	public static VaultUserCertIdentity from(VaultSshProperties.UserCert settings) {
		String regex = settings.getKeyIdPattern();
		String prefix = settings.getIdentityPrefix() == null ? "" : settings.getIdentityPrefix();
		return new VaultUserCertIdentity(regex == null || regex.isBlank() ? null : compile(regex), prefix);
	}

	/**
	 * Validates and compiles an operator's pattern: anchored with {@code ^...$},
	 * exactly one capture group, at most {@value #MAX_PATTERN_LENGTH} characters.
	 */
	static Pattern compile(String regex) {
		String property = "sessionlayer.ca.vault.user-cert.key-id-pattern";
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

	public Mapping map(String keyId) {
		if (pattern == null) {
			return Mapping.refused("vault_key_id_pattern_unset");
		}
		if (keyId == null || keyId.isEmpty() || keyId.length() > MAX_KEY_ID_LENGTH) {
			return Mapping.refused("vault_key_id_unmapped");
		}
		if (generic(keyId)) {
			return Mapping.refused("vault_key_id_generic");
		}
		Matcher matcher = pattern.matcher(keyId);
		if (!matcher.matches()) {
			return Mapping.refused("vault_key_id_unmapped");
		}
		String captured = matcher.group(1);
		if (captured == null || captured.isBlank()) {
			return Mapping.refused("vault_key_id_unmapped");
		}
		if (generic(captured)) {
			return Mapping.refused("vault_key_id_generic");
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
