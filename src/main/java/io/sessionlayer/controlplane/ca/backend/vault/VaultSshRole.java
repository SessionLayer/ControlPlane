package io.sessionlayer.controlplane.ca.backend.vault;

import java.time.Duration;
import java.util.Map;

/**
 * The settings of an SSH engine role that decide whether the Control Plane can
 * use it, as {@code GET /v1/<mount>/roles/<role>} reports them. A field the
 * server does not report reads as its Vault default ({@code false}, empty,
 * zero), which for every check below is the refusing side.
 *
 * @param keyType
 *            {@code ca} for a signing role; {@code otp} roles cannot sign
 * @param notBeforeDuration
 *            how far Vault back-dates {@code valid_after}
 * @param maxTtl
 *            {@link Duration#ZERO} when the role defers to the mount's maximum
 * @param issuerRef
 *            the issuer an OpenBao role signs with; {@code null} on servers
 *            with one CA key per mount
 */
public record VaultSshRole(String keyType, boolean allowUserCertificates, boolean allowHostCertificates,
		boolean allowUserKeyIds, Duration notBeforeDuration, Duration maxTtl, Map<String, String> defaultExtensions,
		Map<String, String> defaultCriticalOptions, String issuerRef) {

	public VaultSshRole {
		defaultExtensions = Map.copyOf(defaultExtensions);
		defaultCriticalOptions = Map.copyOf(defaultCriticalOptions);
	}

	/**
	 * The issuer this role is pinned to, when it is pinned to one other than the
	 * mount's default. Such a role signs with a key {@code config/ca} does not
	 * report, so the adoption has to read that issuer's key instead.
	 */
	public String pinnedIssuer() {
		if (issuerRef == null || issuerRef.isBlank() || "default".equals(issuerRef)) {
			return null;
		}
		return issuerRef;
	}
}
