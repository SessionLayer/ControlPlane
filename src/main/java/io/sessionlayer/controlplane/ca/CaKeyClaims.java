package io.sessionlayer.controlplane.ca;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.UUID;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * The write-once record ({@code runtime.ca_key_claim}) of which CA kind first
 * adopted each CA key and each key container. A claim outlives the CA that made
 * it - expired, drained or deleted - so a key or a Vault mount retired from one
 * kind can never come back as another kind's: a user-facing CA's old mount
 * re-adopted as the session CA would keep signing, through the users' old role
 * and policy, certificates every node accepts.
 *
 * <p>
 * The claim is atomic. The claim value is the primary key, so of two concurrent
 * transactions claiming one value, the second waits on the first's uncommitted
 * row, then finds it - or claims it itself if the first rolled back.
 */
@Component
public class CaKeyClaims {

	private static final String CLAIM = """
			INSERT INTO runtime.ca_key_claim (claim, ca_kind, ca_config_id)
			VALUES (:claim, :caKind, :caConfigId)
			ON CONFLICT (claim) DO NOTHING""";

	private static final String OWNER = "SELECT ca_kind FROM runtime.ca_key_claim WHERE claim = :claim";

	private final DatabaseClient db;

	public CaKeyClaims(DatabaseClient db) {
		this.db = db;
	}

	/**
	 * Claims {@code claim} for {@code caKind} unless it is already claimed, and
	 * returns the kind that owns it: {@code caKind} itself, or the kind that
	 * claimed it first. Run it inside the transaction that adopts the key, so a
	 * refused or failed adoption leaves no claim behind.
	 */
	public Mono<String> claim(String claim, String caKind, UUID caConfigId) {
		return db.sql(CLAIM).bind("claim", claim).bind("caKind", caKind).bind("caConfigId", caConfigId).fetch()
				.rowsUpdated()
				.then(db.sql(OWNER).bind("claim", claim).map(row -> row.get("ca_kind", String.class)).one());
	}

	/** The claim for a CA public key: the SHA-256 of its SubjectPublicKeyInfo. */
	public static String keyClaim(byte[] subjectPublicKeyInfo) {
		try {
			return "key:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(subjectPublicKeyInfo));
		} catch (NoSuchAlgorithmException impossible) {
			throw new IllegalStateException("SHA-256 unavailable", impossible);
		}
	}

	/** The claim for a key container, such as a Vault mount. */
	public static String containerClaim(String backend, String container) {
		return "container:" + backend + ":" + container;
	}
}
