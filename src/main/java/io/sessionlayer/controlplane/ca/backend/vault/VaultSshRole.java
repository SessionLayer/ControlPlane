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
 *            the issuer an OpenBao role signs with ({@code default}, a name or
 *            an id); {@code null} on servers with one CA key per mount
 * @param keyIdFormat
 *            how Vault derives the key id when the requester may not set it;
 *            empty means Vault's per-request {@code vault-<name>-<hash>}
 */
public record VaultSshRole(String keyType, boolean allowUserCertificates, boolean allowHostCertificates,
		boolean allowUserKeyIds, Duration notBeforeDuration, Duration maxTtl, Map<String, String> defaultExtensions,
		Map<String, String> defaultCriticalOptions, String issuerRef, String keyIdFormat) {

	public VaultSshRole {
		defaultExtensions = Map.copyOf(defaultExtensions);
		defaultCriticalOptions = Map.copyOf(defaultCriticalOptions);
		keyIdFormat = keyIdFormat == null ? "" : keyIdFormat;
	}

	/**
	 * Whether the server reports issuers per mount at all (OpenBao does; Vault has
	 * one CA key per mount and reports no {@code issuer_ref}).
	 */
	public boolean serverHasIssuers() {
		return issuerRef != null;
	}

	/**
	 * The issuer this role is pinned to, when it is pinned to one other than the
	 * mount's default. Such a role signs with a key {@code config/ca} does not
	 * report, so the adoption has to read that issuer's key instead. A role that
	 * floats on {@code default} follows whichever issuer the mount's default is
	 * moved to.
	 */
	public String pinnedIssuer() {
		if (issuerRef == null || issuerRef.isBlank() || "default".equals(issuerRef)) {
			return null;
		}
		return issuerRef;
	}
}
