package io.sessionlayer.controlplane.ca.backend.vault;

import jakarta.annotation.PostConstruct;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.util.Locale;
import java.util.regex.Pattern;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * HashiCorp Vault / OpenBao SSH secrets engine CA backend configuration
 * ({@code sessionlayer.ca.vault.*}). Disabled by default: an unconfigured
 * deployment keeps every {@code vault} CA refused by
 * {@link VaultSshSignerFactory}'s absence, never silently local.
 *
 * <p>
 * The address and namespace live here, in process configuration, and nowhere
 * else: a {@code ca_config.key_reference} names only a mount and a role, so a
 * database row cannot point signing at a different Vault server or namespace.
 *
 * <p>
 * Credentials: a token ({@code auth.token}, or {@code auth.token-file} for a
 * Vault Agent sink or a mounted secret, re-read on every call so a rotated
 * token is picked up), or AppRole ({@code auth.approle.*}). Prefer the file
 * forms: a value in a property ends up wherever the environment does. No
 * credential value is ever logged or placed in an exception message.
 */
@ConfigurationProperties(prefix = "sessionlayer.ca.vault")
public class VaultSshProperties {

	public enum AuthMethod {
		TOKEN, APPROLE
	}

	private static final String PREFIX = "sessionlayer.ca.vault.";

	/** One Vault path segment: a mount, namespace or role component. */
	static final Pattern PATH_SEGMENT = Pattern.compile("[A-Za-z0-9_][A-Za-z0-9_.@-]*");

	private boolean enabled = false;

	private String address;

	private boolean allowInsecureEndpoint = false;

	private String namespace;

	// Short enough that a call's every attempt fits inside
	// sessionlayer.ca.sign-timeout
	// (SigningDeadline checks it at startup).
	private Duration timeout = Duration.ofSeconds(3);

	private final Tls tls = new Tls();

	private final Auth auth = new Auth();

	private final UserCert userCert = new UserCert();

	public boolean isEnabled() {
		return enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	public String getAddress() {
		return address;
	}

	public void setAddress(String address) {
		this.address = address;
	}

	public boolean isAllowInsecureEndpoint() {
		return allowInsecureEndpoint;
	}

	public void setAllowInsecureEndpoint(boolean allowInsecureEndpoint) {
		this.allowInsecureEndpoint = allowInsecureEndpoint;
	}

	public String getNamespace() {
		return namespace;
	}

	public void setNamespace(String namespace) {
		this.namespace = namespace;
	}

	public Duration getTimeout() {
		return timeout;
	}

	public void setTimeout(Duration timeout) {
		this.timeout = timeout;
	}

	public Tls getTls() {
		return tls;
	}

	public Auth getAuth() {
		return auth;
	}

	public UserCert getUserCert() {
		return userCert;
	}

	/**
	 * How a user certificate from a Vault-backed user-facing CA maps to a
	 * SessionLayer identity: see {@link VaultUserCertIdentity}. Required before a
	 * user-facing CA can be adopted onto Vault.
	 */
	public static class UserCert {

		/**
		 * Anchored ({@code ^...$}) pattern over the certificate's key id with exactly
		 * one capture group, the identity. Anchor the identity's own shape, not just
		 * the auth mount prefix: {@code ^oidc-([^@\s]+@corp\.example)$} maps Vault OIDC
		 * logins to the identity a Control Plane OIDC sign-in yields, and no other auth
		 * mount whose path starts with {@code oidc-} can produce it.
		 */
		private String keyIdPattern;

		/** Prepended to the captured identity; empty by default. */
		private String identityPrefix = "";

		public String getKeyIdPattern() {
			return keyIdPattern;
		}

		public void setKeyIdPattern(String keyIdPattern) {
			this.keyIdPattern = keyIdPattern;
		}

		public String getIdentityPrefix() {
			return identityPrefix;
		}

		public void setIdentityPrefix(String identityPrefix) {
			this.identityPrefix = identityPrefix;
		}
	}

	public static class Tls {

		/**
		 * PEM bundle of the CA certificates that may issue the Vault server's TLS
		 * certificate. Unset means the JVM's default trust store.
		 */
		private String caFile;

		public String getCaFile() {
			return caFile;
		}

		public void setCaFile(String caFile) {
			this.caFile = caFile;
		}
	}

	public static class Auth {

		private AuthMethod method = AuthMethod.TOKEN;

		private String token;

		private String tokenFile;

		private final AppRole approle = new AppRole();

		public AuthMethod getMethod() {
			return method;
		}

		public void setMethod(AuthMethod method) {
			this.method = method;
		}

		public String getToken() {
			return token;
		}

		public void setToken(String token) {
			this.token = token;
		}

		public String getTokenFile() {
			return tokenFile;
		}

		public void setTokenFile(String tokenFile) {
			this.tokenFile = tokenFile;
		}

		public AppRole getApprole() {
			return approle;
		}
	}

	public static class AppRole {

		private String mount = "approle";

		private String roleId;

		private String secretId;

		private String secretIdFile;

		public String getMount() {
			return mount;
		}

		public void setMount(String mount) {
			this.mount = mount;
		}

		public String getRoleId() {
			return roleId;
		}

		public void setRoleId(String roleId) {
			this.roleId = roleId;
		}

		public String getSecretId() {
			return secretId;
		}

		public void setSecretId(String secretId) {
			this.secretId = secretId;
		}

		public String getSecretIdFile() {
			return secretIdFile;
		}

		public void setSecretIdFile(String secretIdFile) {
			this.secretIdFile = secretIdFile;
		}
	}

	/**
	 * Fails the application context when enabled with a configuration that cannot
	 * reach or authenticate to Vault: otherwise the mistake would surface only at
	 * the first adoption or signature. Pure validation - no file, network or
	 * database access, so a Vault Agent sidecar that writes its token file after
	 * this process starts does not crash-loop it.
	 *
	 * <p>
	 * Messages never quote a credential, and quote the address only as
	 * {@code scheme://host[:port]}: an address carrying userinfo is refused without
	 * echoing it.
	 */
	@PostConstruct
	void validate() {
		// Checked even when the backend is disabled: a Vault-backed user-facing CA
		// adopted earlier is still trusted, and its certificates resolve through it.
		if (present(userCert.keyIdPattern)) {
			VaultUserCertIdentity.compile(userCert.keyIdPattern);
		}
		String prefix = userCert.identityPrefix == null ? "" : userCert.identityPrefix;
		if (prefix.length() > 64 || prefix.chars().anyMatch(c -> c <= 0x20 || c == 0x7f)) {
			throw new IllegalStateException(PREFIX + "user-cert.identity-prefix must be at most 64 characters with"
					+ " no whitespace or control characters");
		}
		if (!enabled) {
			return;
		}
		normalizedAddress();
		normalizedNamespace();
		if (timeout == null || timeout.isNegative() || timeout.isZero()) {
			throw new IllegalStateException(PREFIX + "timeout must be a positive duration");
		}
		if (present(tls.caFile) && "http".equals(scheme())) {
			throw new IllegalStateException(PREFIX + "tls.ca-file is set but " + PREFIX
					+ "address uses http, so no TLS would be negotiated with it");
		}
		validateAuth();
	}

	/**
	 * The validated address as {@code scheme://host[:port]}, with no path, query,
	 * fragment or userinfo.
	 */
	URI normalizedAddress() {
		if (!present(address)) {
			throw new IllegalStateException(PREFIX + "address is required when " + PREFIX + "enabled=true");
		}
		URI uri;
		try {
			uri = new URI(address.trim());
		} catch (URISyntaxException e) {
			throw new IllegalStateException(PREFIX + "address is not a valid URI");
		}
		if (!uri.isAbsolute() || uri.getHost() == null || uri.getHost().isBlank()) {
			throw new IllegalStateException(PREFIX + "address must be an absolute URL with a host");
		}
		if (uri.getRawUserInfo() != null) {
			throw new IllegalStateException(PREFIX + "address must not carry userinfo: authenticate with " + PREFIX
					+ "auth.* instead of credentials in the URL");
		}
		String authority = uri.getScheme().toLowerCase(Locale.ROOT) + "://" + uri.getHost()
				+ (uri.getPort() == -1 ? "" : ":" + uri.getPort());
		if (uri.getRawQuery() != null || uri.getRawFragment() != null
				|| (uri.getRawPath() != null && !uri.getRawPath().isEmpty() && !"/".equals(uri.getRawPath()))) {
			throw new IllegalStateException(PREFIX + "address must be just the server, " + authority
					+ ", with no path, query or fragment: the Control Plane adds the /v1/ API path itself");
		}
		String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
		if ("https".equals(scheme)) {
			return URI.create(authority);
		}
		if (!"http".equals(scheme)) {
			throw new IllegalStateException(PREFIX + "address " + authority + " must use https");
		}
		if (!allowInsecureEndpoint) {
			throw new IllegalStateException(PREFIX + "address " + authority + " must use https unless " + PREFIX
					+ "allow-insecure-endpoint=true (dev/test only): over http the Vault token and every"
					+ " certificate request cross the network in the clear");
		}
		return URI.create(authority);
	}

	/**
	 * The namespace without leading or trailing slashes, or {@code null} when none
	 * is configured.
	 */
	String normalizedNamespace() {
		if (!present(namespace)) {
			return null;
		}
		String trimmed = stripSlashes(namespace.trim());
		if (!validPath(trimmed)) {
			throw new IllegalStateException(PREFIX + "namespace must be one or more '/'-separated segments of"
					+ " letters, digits, '_', '-', '.' and '@'");
		}
		return trimmed;
	}

	private void validateAuth() {
		requireWellFormed(auth.token, "auth.token");
		requireWellFormed(auth.approle.roleId, "auth.approle.role-id");
		requireWellFormed(auth.approle.secretId, "auth.approle.secret-id");
		AuthMethod method = auth.method == null ? AuthMethod.TOKEN : auth.method;
		if (method == AuthMethod.TOKEN) {
			if (present(auth.token) == present(auth.tokenFile)) {
				throw new IllegalStateException("exactly one of " + PREFIX + "auth.token and " + PREFIX
						+ "auth.token-file must be set when " + PREFIX + "auth.method=token");
			}
			if (anyAppRoleSetting()) {
				throw new IllegalStateException(PREFIX + "auth.approle.* is set but " + PREFIX
						+ "auth.method=token; set auth.method=approle or remove the AppRole settings");
			}
			return;
		}
		if (present(auth.token) || present(auth.tokenFile)) {
			throw new IllegalStateException(PREFIX + "auth.token/token-file is set but " + PREFIX
					+ "auth.method=approle; remove the token settings");
		}
		AppRole appRole = auth.approle;
		if (!present(appRole.roleId)) {
			throw new IllegalStateException(
					PREFIX + "auth.approle.role-id is required when " + PREFIX + "auth.method=approle");
		}
		if (present(appRole.secretId) == present(appRole.secretIdFile)) {
			throw new IllegalStateException("exactly one of " + PREFIX + "auth.approle.secret-id and " + PREFIX
					+ "auth.approle.secret-id-file must be set when " + PREFIX + "auth.method=approle");
		}
		if (!present(appRole.mount) || !validPath(stripSlashes(appRole.mount.trim()))) {
			throw new IllegalStateException(PREFIX + "auth.approle.mount must be a Vault auth mount path");
		}
	}

	/**
	 * A credential set in a property must be visible ASCII: a CR, LF or NUL would
	 * otherwise surface later as a refused header whose JDK message quotes the
	 * value. The value is never echoed here.
	 */
	private static void requireWellFormed(String value, String property) {
		if (present(value) && !VaultSshCredentials.wellFormed(value.trim())) {
			throw new IllegalStateException(PREFIX + property + " holds characters a Vault credential cannot contain"
					+ " (only visible ASCII is allowed)");
		}
	}

	private boolean anyAppRoleSetting() {
		AppRole appRole = auth.approle;
		return present(appRole.roleId) || present(appRole.secretId) || present(appRole.secretIdFile);
	}

	private String scheme() {
		try {
			String scheme = new URI(address.trim()).getScheme();
			return scheme == null ? "" : scheme.toLowerCase(Locale.ROOT);
		} catch (URISyntaxException e) {
			return "";
		}
	}

	static boolean validPath(String path) {
		if (path.isEmpty() || path.length() > 256) {
			return false;
		}
		for (String segment : path.split("/", -1)) {
			if (!PATH_SEGMENT.matcher(segment).matches()) {
				return false;
			}
		}
		return true;
	}

	static String stripSlashes(String value) {
		int start = 0;
		int end = value.length();
		while (start < end && value.charAt(start) == '/') {
			start++;
		}
		while (end > start && value.charAt(end - 1) == '/') {
			end--;
		}
		return value.substring(start, end);
	}

	private static boolean present(String value) {
		return value != null && !value.isBlank();
	}
}
