package io.sessionlayer.controlplane.authz;

import java.time.Duration;
import java.util.List;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Flux;

/**
 * Refuses to start when a table looked up by a person's identity holds an email
 * not in its canonical spelling ({@link IdentityMatching#canonical}). Only a
 * database written before identity folding holds one, and exact lookups would
 * silently miss it: a pin revocation that revokes nothing, a break-glass
 * credential or OTP not found, a session limit split across spellings. 1.0 is a
 * fresh install; this makes such an upgrade fail closed rather than half work.
 *
 * <p>
 * Only live rows are read (unrevoked, unused, unexpired credentials, open
 * leases and sessions, unexpired device flows): those are what an exact lookup
 * acts on, and they stay few however old the install, so the boot cost is
 * constant. History is only listed, and listings match both spellings. Only
 * columns every writer canonicalizes are checked: a JIT requester or audit
 * actor can legitimately be a Basic or service-account name kept exactly.
 */
@Component
class StoredIdentityGuard implements SmartInitializingSingleton {

	/**
	 * A table in the runtime schema, its identity column, and what makes a row
	 * live.
	 */
	record Checked(String table, String column, String live) {
	}

	static final List<Checked> COLUMNS = List.of(
			new Checked("pin", "identity", "revoked_at IS NULL AND expires_at > now()"),
			new Checked("otp", "identity", "used IS NOT TRUE AND expires_at > now()"),
			new Checked("breakglass_credential", "identity",
					"revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now())"),
			new Checked("breakglass_offline_code", "identity",
					"used IS NOT TRUE AND revoked_at IS NULL AND expires_at > now()"),
			new Checked("breakglass_token", "identity", "used IS NOT TRUE AND expires_at > now()"),
			new Checked("device_flow", "identity", "expires_at > now()"),
			// As the session limit counts them: no expiry is live until released.
			new Checked("session_lease", "identity",
					"released_at IS NULL AND (expires_at IS NULL OR expires_at > now())"),
			new Checked("ssh_session", "identity", "ended_at IS NULL"));

	private static final Duration TIMEOUT = Duration.ofMinutes(2);

	private final DatabaseClient db;
	private final IdentityMatching identities;

	StoredIdentityGuard(DatabaseClient db, IdentityMatching identities) {
		this.db = db;
		this.identities = identities;
	}

	@Override
	public void afterSingletonsInstantiated() {
		List<String> offending = offendingColumns().collectList().block(TIMEOUT);
		if (offending != null && !offending.isEmpty()) {
			throw new IllegalStateException("identities are stored in a spelling this Control Plane no longer looks"
					+ " up (" + String.join(", ", offending) + "): the database predates email identity folding."
					+ " 1.0 needs a fresh database; see the 1.0 release notes");
		}
	}

	Flux<String> offendingColumns() {
		if (identities != IdentityMatching.EMAIL) {
			return Flux.empty();
		}
		return Flux.fromIterable(COLUMNS).concatMap(checked -> {
			String column = checked.column();
			// Candidates only: an ASCII value PostgreSQL's lower() leaves alone is
			// already lower case, so just upper-case or non-ASCII values reach the check.
			String sql = "SELECT DISTINCT " + column + " FROM runtime." + checked.table() + " WHERE (" + checked.live()
					+ ") AND " + column + " LIKE '%@%' AND (" + column + " <> lower(" + column + ") OR octet_length("
					+ column + ") <> char_length(" + column + "))";
			return db.sql(sql).map(row -> row.get(0, String.class)).all()
					.filter(value -> !value.equals(identities.canonical(value))).next()
					.map(value -> "runtime." + checked.table() + "." + column);
		});
	}
}
