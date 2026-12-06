package io.sessionlayer.controlplane.authz;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sessionlayer.controlplane.support.AbstractAuthIT;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.r2dbc.core.DatabaseClient;

/**
 * A database written before identities were folded holds spellings exact
 * lookups miss (a revocation that revokes nothing); the Control Plane refuses
 * to start on one rather than half work.
 */
class StoredIdentityGuardIT extends AbstractAuthIT {

	@Autowired
	StoredIdentityGuard guard;
	@Autowired
	DatabaseClient db;

	@Test
	void aPinStoredUnderAnUnfoldedSpellingStopsTheStart() {
		UUID id = UUID.randomUUID();
		insertPin(id, "Legacy-" + id + "@Corp.Example");
		try {
			assertThat(guard.offendingColumns().collectList().block()).containsExactly("runtime.pin.identity");
			assertThatThrownBy(guard::afterSingletonsInstantiated).isInstanceOf(IllegalStateException.class)
					.hasMessageContaining("runtime.pin.identity").hasMessageNotContaining("Legacy-");
		} finally {
			db.sql("DELETE FROM runtime.pin WHERE id = :id").bind("id", id).fetch().rowsUpdated().block();
		}
	}

	@Test
	void foldedAndOpaqueIdentitiesStart() {
		UUID folded = UUID.randomUUID();
		UUID opaque = UUID.randomUUID();
		insertPin(folded, "rené-" + folded + "@corp.example");
		insertPin(opaque, "00uAbC-" + opaque);
		try {
			assertThat(guard.offendingColumns().collectList().block()).isEmpty();
			guard.afterSingletonsInstantiated();
		} finally {
			db.sql("DELETE FROM runtime.pin WHERE id IN (:a, :b)").bind("a", folded).bind("b", opaque).fetch()
					.rowsUpdated().block();
		}
	}

	private void insertPin(UUID id, String identity) {
		db.sql("INSERT INTO runtime.pin (id, fingerprint, identity, principals, expires_at)"
				+ " VALUES (:id, :fp, :identity, ARRAY['deploy'], now() + interval '10 minutes')").bind("id", id)
				.bind("fp", "SHA256:" + id).bind("identity", identity).fetch().rowsUpdated().block();
	}
}
