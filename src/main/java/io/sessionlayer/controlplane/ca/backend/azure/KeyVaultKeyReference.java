package io.sessionlayer.controlplane.ca.backend.azure;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.regex.Pattern;

/**
 * A parsed, validated {@code ca_config.key_reference} for the
 * {@code azure_keyvault} backend:
 * {@code https://<vault>/keys/<name>/<version>}. Parsing is pure (no network),
 * so the security properties are testable without a vault:
 *
 * <ul>
 * <li><b>Pinned.</b> A version-less reference is refused: floating the signing
 * key under a running CA would emit certificates no node trusts, since the CA's
 * public half is distributed at the pinned version. The version is also
 * allow-listed to Key Vault's grammar (32 lowercase hex characters), so a fake
 * like {@code v1} cannot satisfy the "has a fourth segment" check.</li>
 * <li><b>Allow-listed authority.</b> Scheme, host and port (default-port
 * normalized) must equal the configured
 * {@code sessionlayer.ca.azure.vault-uri}, so a {@code ca_config} row cannot
 * redirect signing to another vault: the anchor lives in process configuration,
 * out of a compromised database's reach.</li>
 * <li><b>Allow-listed name/version characters.</b> Both segments are matched
 * against Key Vault's naming grammar, not merely screened for known-bad shapes,
 * so a control character surviving {@code java.net.URI}'s percent-decoding has
 * nowhere to hide in a value nothing downstream re-escapes.</li>
 * </ul>
 */
public final class KeyVaultKeyReference {

	private static final int HTTPS_DEFAULT_PORT = 443;

	private static final Pattern KEY_NAME = Pattern.compile("[0-9A-Za-z-]+");

	private static final Pattern KEY_VERSION = Pattern.compile("[0-9a-f]{32}");

	private final String vaultUrl;
	private final String keyName;
	private final String keyVersion;

	private KeyVaultKeyReference(String vaultUrl, String keyName, String keyVersion) {
		this.vaultUrl = vaultUrl;
		this.keyName = keyName;
		this.keyVersion = keyVersion;
	}

	public static final class InvalidKeyReference extends RuntimeException {
		public InvalidKeyReference(String message) {
			super(message);
		}
	}

	public static KeyVaultKeyReference parse(String keyReference, String allowedVaultUri) {
		if (keyReference == null || keyReference.isBlank()) {
			throw new InvalidKeyReference("CA key_reference is empty");
		}
		URI uri = parseAbsoluteHttps(keyReference);
		if (uri.getRawUserInfo() != null) {
			// Key Vault never produces userinfo, and it is the classic way to fool naive
			// host checks (the part before '@' looks like a host). java.net.URI resolves
			// it correctly, but refuse it rather than trust every parser this string
			// travels through to agree.
			throw new InvalidKeyReference("CA key_reference '" + keyReference + "' must not contain userinfo");
		}
		URI allowed = parseAllowedVaultUri(allowedVaultUri);
		if (!sameAuthority(allowed, uri)) {
			throw new InvalidKeyReference("CA key_reference authority '" + uri.getAuthority()
					+ "' is not the configured Key Vault (sessionlayer.ca.azure.vault-uri '" + allowed.getAuthority()
					+ "') - only the configured vault is permitted");
		}
		String[] segments = splitPath(uri, keyReference);
		if (!"keys".equals(segments[1])) {
			throw new InvalidKeyReference(
					"CA key_reference path '" + uri.getRawPath() + "' is not of the form /keys/{name}/{version}");
		}
		String name = segments[2];
		if (!KEY_NAME.matcher(name).matches()) {
			throw new InvalidKeyReference("CA key_reference '" + keyReference + "' has an invalid key name");
		}
		if (segments.length < 4) {
			throw new InvalidKeyReference("CA key_reference '" + keyReference
					+ "' has no key version - Key Vault CA keys must be version-pinned, so a floating reference is"
					+ " refused rather than resolved to whatever it would normalize to");
		}
		if (!KEY_VERSION.matcher(segments[3]).matches()) {
			throw new InvalidKeyReference("CA key_reference '" + keyReference
					+ "' has an invalid key version - a real Key Vault version is 32 lowercase hex characters, and a"
					+ " value that merely occupies the version position (present but not a real version) is refused"
					+ " the same as one that is absent");
		}
		if (segments.length > 4) {
			throw new InvalidKeyReference(
					"CA key_reference path '" + uri.getRawPath() + "' has unexpected extra segments");
		}
		// As written, not port-normalized: this is the SDK's vault URL, and Key Vault
		// identifiers never carry an explicit default port. Only the comparison above
		// is port-normalized.
		String vaultUrl = uri.getScheme() + "://" + uri.getHost() + (uri.getPort() == -1 ? "" : ":" + uri.getPort());
		return new KeyVaultKeyReference(vaultUrl, name, segments[3]);
	}

	private static boolean sameAuthority(URI allowed, URI reference) {
		if (!"https".equalsIgnoreCase(reference.getScheme()) || !"https".equalsIgnoreCase(allowed.getScheme())) {
			return false;
		}
		if (!allowed.getHost().equalsIgnoreCase(reference.getHost())) {
			return false;
		}
		return normalizedPort(allowed) == normalizedPort(reference);
	}

	private static int normalizedPort(URI uri) {
		return uri.getPort() == -1 ? HTTPS_DEFAULT_PORT : uri.getPort();
	}

	private static URI parseAbsoluteHttps(String keyReference) {
		URI uri;
		try {
			uri = new URI(keyReference);
		} catch (URISyntaxException e) {
			throw new InvalidKeyReference("CA key_reference '" + keyReference + "' is not a valid absolute HTTPS URL");
		}
		if (!uri.isAbsolute() || uri.getHost() == null || uri.getHost().isBlank()
				|| !"https".equalsIgnoreCase(uri.getScheme())) {
			throw new InvalidKeyReference("CA key_reference '" + keyReference + "' is not a valid absolute HTTPS URL");
		}
		return uri;
	}

	private static URI parseAllowedVaultUri(String allowedVaultUri) {
		try {
			URI allowed = new URI(allowedVaultUri);
			if (allowed.getHost() == null) {
				throw new URISyntaxException(allowedVaultUri, "no host");
			}
			return allowed;
		} catch (URISyntaxException e) {
			// AzureKeyVaultProperties already refuses to start on this, so reaching here
			// means that guard was bypassed, not a bad key_reference.
			throw new IllegalStateException(
					"sessionlayer.ca.azure.vault-uri '" + allowedVaultUri + "' is not a usable absolute URI", e);
		}
	}

	private static String[] splitPath(URI uri, String keyReference) {
		String path = uri.getPath();
		// "/keys/..." splits to ["", "keys", name, version, ...]. Deliberately not
		// normalized: a ".." path either grows past 4 segments or survives as a
		// literal ".."/"." name or version, which KEY_NAME/KEY_VERSION reject, so it
		// never resolves into a different key.
		String[] segments = (path == null ? "" : path).split("/");
		if (segments.length < 3) {
			throw new InvalidKeyReference(
					"CA key_reference '" + keyReference + "' path is not of the form /keys/{name}/{version}");
		}
		return segments;
	}

	public String vaultUrl() {
		return vaultUrl;
	}

	public String keyName() {
		return keyName;
	}

	public String keyVersion() {
		return keyVersion;
	}

	public String keyIdentifier() {
		return vaultUrl + "/keys/" + keyName + "/" + keyVersion;
	}
}
