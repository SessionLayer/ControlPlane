package io.sessionlayer.controlplane.ca.backend.vault;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * Where the Control Plane's Vault token comes from. Three sources, chosen by
 * {@code sessionlayer.ca.vault.auth.*}:
 *
 * <ul>
 * <li>a static token - the operator renews it (a periodic token) or replaces it
 * with a restart;</li>
 * <li>a token file, re-read on every call - a Vault Agent sink or a mounted
 * secret, so rotation outside this process is picked up with no restart;</li>
 * <li>AppRole - this process logs in, caches the token for three quarters of
 * its lease, and logs in again when it ages out or is refused.</li>
 * </ul>
 *
 * <p>
 * {@link #secrets()} lists every credential value currently held, so error text
 * from the server can be scrubbed of them before it is kept anywhere.
 */
abstract sealed class VaultSshCredentials {

	private static final Logger LOG = LoggerFactory.getLogger(VaultSshCredentials.class);

	private static final int MAX_CREDENTIAL_FILE_BYTES = 16 * 1024;

	/** Performs an unauthenticated {@code POST /v1/auth/<mount>/login}. */
	@FunctionalInterface
	interface Login {
		JsonNode login(String mount, ObjectNode body);
	}

	/**
	 * Whether {@code value} can be a Vault credential: visible ASCII only, at most
	 * 4096 characters. Vault tokens, AppRole role and secret ids are all of that
	 * shape. Anything else - a CR, LF or NUL above all - is refused before it can
	 * reach a request header, where the JDK's own refusal would quote the whole
	 * value into an exception message.
	 */
	static boolean wellFormed(String value) {
		return value != null && !value.isEmpty() && value.length() <= 4096
				&& value.chars().allMatch(c -> c >= 0x21 && c <= 0x7e);
	}

	/** The token to send now; may log in first. */
	abstract String token(Login login);

	/**
	 * Called when Vault refused {@code usedToken}. Returns whether a retry with a
	 * fresh token can succeed where this one failed.
	 */
	abstract boolean refreshAfterDenied(String usedToken);

	/** Every credential value this source currently holds. */
	abstract List<String> secrets();

	static VaultSshCredentials from(VaultSshProperties.Auth auth, Clock clock) {
		VaultSshProperties.AuthMethod method = auth.getMethod() == null
				? VaultSshProperties.AuthMethod.TOKEN
				: auth.getMethod();
		return switch (method) {
			case TOKEN -> present(auth.getToken())
					? new StaticToken(auth.getToken().trim())
					: new FileToken(Path.of(auth.getTokenFile().trim()));
			case APPROLE -> {
				VaultSshProperties.AppRole appRole = auth.getApprole();
				CredentialValue secretId = present(appRole.getSecretId())
						? new FixedValue(appRole.getSecretId().trim())
						: new FileValue(Path.of(appRole.getSecretIdFile().trim()),
								"sessionlayer.ca.vault.auth.approle.secret-id-file");
				yield new AppRoleLogin(VaultSshProperties.stripSlashes(appRole.getMount().trim()),
						appRole.getRoleId().trim(), secretId, clock);
			}
		};
	}

	static final class StaticToken extends VaultSshCredentials {

		private final String token;

		StaticToken(String token) {
			this.token = token;
		}

		@Override
		String token(Login login) {
			return token;
		}

		@Override
		boolean refreshAfterDenied(String usedToken) {
			return false;
		}

		@Override
		List<String> secrets() {
			return List.of(token);
		}
	}

	static final class FileToken extends VaultSshCredentials {

		private final FileValue file;

		FileToken(Path path) {
			this.file = new FileValue(path, "sessionlayer.ca.vault.auth.token-file");
		}

		@Override
		String token(Login login) {
			return file.read();
		}

		@Override
		boolean refreshAfterDenied(String usedToken) {
			// Vault Agent may have rewritten the sink between the read and the refusal.
			return !file.read().equals(usedToken);
		}

		@Override
		List<String> secrets() {
			return file.lastRead();
		}
	}

	static final class AppRoleLogin extends VaultSshCredentials {

		private record Cached(String token, Instant refreshAt) {
		}

		private final String mount;
		private final String roleId;
		private final CredentialValue secretId;
		private final Clock clock;
		private volatile Cached cached;

		AppRoleLogin(String mount, String roleId, CredentialValue secretId, Clock clock) {
			this.mount = mount;
			this.roleId = roleId;
			this.secretId = secretId;
			this.clock = clock;
		}

		@Override
		String token(Login login) {
			Cached current = cached;
			if (current != null && clock.instant().isBefore(current.refreshAt())) {
				return current.token();
			}
			synchronized (this) {
				current = cached;
				if (current != null && clock.instant().isBefore(current.refreshAt())) {
					return current.token();
				}
				current = login(login);
				cached = current;
				return current.token();
			}
		}

		private Cached login(Login login) {
			ObjectNode body = JsonNodeFactory.instance.objectNode();
			body.put("role_id", roleId);
			body.put("secret_id", secretId.read());
			JsonNode auth = login.login(mount, body).path("auth");
			JsonNode token = auth.path("client_token");
			if (!token.isString() || !wellFormed(token.asString())) {
				throw new VaultSshException(VaultSshException.Kind.MALFORMED_RESPONSE, 200,
						"the AppRole login response carried no usable client token");
			}
			long leaseSeconds = auth.path("lease_duration").asLong(0);
			// Three quarters of the lease leaves room for a slow call made just before
			// the refresh point; a lease of 0 is a token that does not expire.
			Instant refreshAt = leaseSeconds <= 0
					? Instant.MAX
					: clock.instant().plus(Duration.ofSeconds(Math.max(1, leaseSeconds * 3 / 4)));
			return new Cached(token.asString(), refreshAt);
		}

		@Override
		boolean refreshAfterDenied(String usedToken) {
			synchronized (this) {
				Cached current = cached;
				if (current != null && current.token().equals(usedToken)) {
					cached = null;
				}
			}
			return true;
		}

		@Override
		List<String> secrets() {
			List<String> values = new ArrayList<>(secretId.lastRead());
			values.add(roleId);
			Cached current = cached;
			if (current != null) {
				values.add(current.token());
			}
			return values;
		}
	}

	sealed interface CredentialValue permits FixedValue, FileValue {

		String read();

		List<String> lastRead();
	}

	record FixedValue(String value) implements CredentialValue {

		@Override
		public String read() {
			return value;
		}

		@Override
		public List<String> lastRead() {
			return List.of(value);
		}

		@Override
		public String toString() {
			return "FixedValue[redacted]";
		}
	}

	/**
	 * A credential re-read from a file on every use. The path is configuration and
	 * may be named in a message; the content never is.
	 *
	 * <p>
	 * A file any local user can read is refused: the token in it is the Control
	 * Plane's authority to sign certificates. A group-readable file is used with a
	 * warning, once, since that is Vault Agent's default sink mode ({@code 0640})
	 * and the group may be the agent's own; {@code 0600} or {@code 0400} is
	 * recommended. On a filesystem without POSIX permissions nothing is checked.
	 */
	static final class FileValue implements CredentialValue {

		private final Path path;
		private final String property;
		private final AtomicBoolean warnedGroupReadable = new AtomicBoolean();
		private volatile String last;

		FileValue(Path path, String property) {
			this.path = path;
			this.property = property;
		}

		@Override
		public String read() {
			requirePrivate();
			String value;
			try (InputStream in = Files.newInputStream(path)) {
				byte[] content = in.readNBytes(MAX_CREDENTIAL_FILE_BYTES + 1);
				if (content.length > MAX_CREDENTIAL_FILE_BYTES) {
					throw new VaultSshException(VaultSshException.Kind.CREDENTIALS_UNAVAILABLE, -1,
							"the file named by " + property + " (" + path + ") is larger than a Vault credential");
				}
				value = new String(content, StandardCharsets.UTF_8).trim();
			} catch (IOException e) {
				throw new VaultSshException(VaultSshException.Kind.CREDENTIALS_UNAVAILABLE, -1, "the file named by "
						+ property + " (" + path + ") could not be read (" + e.getClass().getSimpleName() + ")");
			}
			if (value.isEmpty()) {
				throw new VaultSshException(VaultSshException.Kind.CREDENTIALS_UNAVAILABLE, -1,
						"the file named by " + property + " (" + path + ") is empty");
			}
			if (!wellFormed(value)) {
				throw new VaultSshException(VaultSshException.Kind.CREDENTIALS_UNAVAILABLE, -1,
						"the file named by " + property + " (" + path + ") holds characters a Vault credential"
								+ " cannot contain (only visible ASCII is allowed)");
			}
			last = value;
			return value;
		}

		@Override
		public List<String> lastRead() {
			String value = last;
			return value == null ? List.of() : List.of(value);
		}

		private void requirePrivate() {
			Set<PosixFilePermission> permissions;
			try {
				permissions = Files.getPosixFilePermissions(path);
			} catch (UnsupportedOperationException notPosix) {
				return;
			} catch (IOException unreadable) {
				// Reported by the read that follows, with the same message as any other
				// unreadable credential file.
				return;
			}
			if (permissions.contains(PosixFilePermission.OTHERS_READ)) {
				throw new VaultSshException(VaultSshException.Kind.CREDENTIALS_UNAVAILABLE, -1,
						"the file named by " + property + " (" + path + ") is readable by every local user;"
								+ " restrict it to 0600 or 0400 (for a Kubernetes secret volume, defaultMode 0400)");
			}
			if (permissions.contains(PosixFilePermission.GROUP_READ)
					&& warnedGroupReadable.compareAndSet(false, true)) {
				LOG.warn("the file named by {} ({}) is group-readable; every member of its group can read the Vault"
						+ " credential in it. 0600 or 0400 is recommended.", property, path);
			}
		}
	}

	private static boolean present(String value) {
		return value != null && !value.isBlank();
	}
}
