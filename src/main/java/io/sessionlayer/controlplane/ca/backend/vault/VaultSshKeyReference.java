package io.sessionlayer.controlplane.ca.backend.vault;

/**
 * A parsed, validated {@code ca_config.key_reference} for the {@code vault}
 * backend: {@code <mount>/roles/<role>}, the same path an operator writes the
 * role to ({@code vault write ssh-session/roles/session ...}). The mount may
 * itself contain slashes ({@code teams/a/ssh/roles/session}); the role is the
 * segment after the last {@code /roles/}, and a Vault role name cannot contain
 * a slash, so the split is unambiguous.
 *
 * <p>
 * Parsing is pure. Every segment is allow-listed (letters, digits, {@code _},
 * {@code -}, {@code .}, {@code @}; never {@code .} or {@code ..} alone), so the
 * mount and role can be placed in a request path without escaping and cannot
 * climb out of {@code /v1/<mount>/}. The server and namespace are not part of
 * the reference at all - they come from {@code sessionlayer.ca.vault.*} - so a
 * row cannot redirect signing to a Vault the operator did not configure.
 */
public record VaultSshKeyReference(String mount, String role) {

	private static final String ROLES = "/roles/";

	private static final int MAX_ROLE_LENGTH = 128;

	public static final class InvalidKeyReference extends RuntimeException {
		public InvalidKeyReference(String message) {
			super(message);
		}
	}

	public static VaultSshKeyReference parse(String keyReference) {
		if (keyReference == null || keyReference.isBlank()) {
			throw new InvalidKeyReference("CA key_reference is empty");
		}
		String trimmed = keyReference.trim();
		int split = trimmed.lastIndexOf(ROLES);
		if (split <= 0) {
			throw new InvalidKeyReference(
					"a vault CA key_reference must be of the form <mount>/roles/<role>, e.g. ssh-session/roles/session");
		}
		String mount = trimmed.substring(0, split);
		String role = trimmed.substring(split + ROLES.length());
		if (!VaultSshProperties.validPath(mount)) {
			throw new InvalidKeyReference("the mount in a vault CA key_reference must be one or more '/'-separated"
					+ " segments of letters, digits, '_', '-', '.' and '@', with no leading or trailing '/'");
		}
		if (role.length() > MAX_ROLE_LENGTH || !VaultSshProperties.PATH_SEGMENT.matcher(role).matches()) {
			throw new InvalidKeyReference("the role in a vault CA key_reference must be a single segment of letters,"
					+ " digits, '_', '-', '.' and '@'");
		}
		return new VaultSshKeyReference(mount, role);
	}

	/** The canonical {@code <mount>/roles/<role>} form stored in the row. */
	public String canonical() {
		return mount + ROLES + role;
	}

	@Override
	public String toString() {
		return canonical();
	}
}
