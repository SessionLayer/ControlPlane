package io.sessionlayer.controlplane.authz;

import java.time.Duration;
import java.util.List;
import org.springframework.beans.factory.SmartInitializingSingleton;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Flux;

/**
 * Refuses to start, before the server accepts a request, when a table that is
 * looked up by a person's identity holds an email in other than its canonical
 * spelling ({@link IdentityMatching#canonical}). Only a database written by a
 * build that predates identity folding holds one, and exact lookups would
 * silently miss it: a pin revocation that revokes nothing, a break-glass
 * credential or OTP no longer found, a session limit split across spellings.
 * 1.0 is a fresh install; this makes an upgrade from such a database fail
 * closed rather than half work.
 *
 * <p>
 * Only columns every writer canonicalizes are checked. A JIT requester or an
 * audit actor can legitimately be a Basic or service-account name kept exactly,
 * so they are not.
 */
@Component
class StoredIdentityGuard implements SmartInitializingSingleton {

	static final List<String> COLUMNS = List.of("runtime.pin.identity", "runtime.otp.identity",
			"runtime.breakglass_credential.identity", "runtime.breakglass_offline_code.identity",
			"runtime.breakglass_token.identity", "runtime.breakglass_activation.identity",
			"runtime.device_flow.identity", "runtime.session_lease.identity", "runtime.ssh_session.identity");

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
		return Flux.fromIterable(COLUMNS).concatMap(qualified -> {
			int dot = qualified.lastIndexOf('.');
			String table = qualified.substring(0, dot);
			String column = qualified.substring(dot + 1);
			// Candidates only: an ASCII value PostgreSQL's lower() leaves alone is
			// already lower case, so just upper-case or non-ASCII values reach the check.
			String sql = "SELECT DISTINCT " + column + " FROM " + table + " WHERE " + column + " LIKE '%@%' AND ("
					+ column + " <> lower(" + column + ") OR octet_length(" + column + ") <> char_length(" + column
					+ "))";
			return db.sql(sql).map(row -> row.get(0, String.class)).all()
					.filter(value -> !value.equals(identities.canonical(value))).next().map(value -> qualified);
		});
	}
}
