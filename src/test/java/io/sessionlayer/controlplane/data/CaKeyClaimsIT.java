package io.sessionlayer.controlplane.data;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.ca.CaKeyClaims;
import java.time.Duration;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;
import reactor.test.StepVerifier;
import reactor.util.function.Tuple2;

/**
 * {@code runtime.ca_key_claim} on a real Postgres: the first kind to claim a CA
 * key or key container owns it for good, a concurrent claim for another kind
 * waits for the first transaction and then loses to it, a rolled-back claim
 * leaves nothing behind, and no role - not even the owner - can update, delete
 * or truncate a claim.
 */
class CaKeyClaimsIT extends AbstractDataIT {

	@Autowired
	private CaKeyClaims claims;

	@Autowired
	private TransactionalOperator tx;

	@Autowired
	private DatabaseClient db;

	private static String container() {
		return CaKeyClaims.containerClaim("vault", "Vault mount 'ssh-" + UUID.randomUUID() + "'");
	}

	@Test
	void theFirstKindToClaimOwnsItAndLaterClaimsAreToldWhoOwnsIt() {
		String claim = container();

		assertThat(claims.claim(claim, "user", UUID.randomUUID()).block()).isEqualTo("user");
		assertThat(claims.claim(claim, "session", UUID.randomUUID()).block()).isEqualTo("user");
		assertThat(claims.claim(claim, "user", UUID.randomUUID()).block()).isEqualTo("user");
	}

	@Test
	void aKeyClaimIsTheSha256OfTheKey() {
		String claim = CaKeyClaims.keyClaim(new byte[]{1, 2, 3});

		assertThat(claim).matches("key:[0-9a-f]{64}");
		assertThat(claims.claim(claim, "host", UUID.randomUUID()).block()).isEqualTo("host");
	}

	/**
	 * Two rotations adopting one mount for different kinds at once: the second
	 * claim waits on the first's uncommitted row and, once it commits, is told the
	 * first kind owns it. No window lets both through.
	 */
	@Test
	void aConcurrentClaimForAnotherKindWaitsForTheFirstAndLoses() {
		String claim = container();
		Mono<String> first = tx.transactional(claims.claim(claim, "user", UUID.randomUUID())
				.flatMap(owner -> Mono.delay(Duration.ofMillis(1500)).thenReturn(owner)));
		Mono<Long> second = Mono.delay(Duration.ofMillis(300)).then(Mono.defer(() -> {
			long started = System.nanoTime();
			return tx.transactional(claims.claim(claim, "session", UUID.randomUUID()))
					.map(owner -> owner.equals("user") ? System.nanoTime() - started : -1L);
		}));

		Tuple2<String, Long> outcome = Mono
				.zip(first.subscribeOn(Schedulers.boundedElastic()), second.subscribeOn(Schedulers.boundedElastic()))
				.block(Duration.ofSeconds(30));

		assertThat(outcome.getT1()).isEqualTo("user");
		assertThat(outcome.getT2()).as("the second claim is told 'user' owns it").isNotNegative();
		assertThat(Duration.ofNanos(outcome.getT2())).as("and waited for the first transaction to commit")
				.isGreaterThan(Duration.ofMillis(800));
	}

	@Test
	void aClaimWhoseTransactionRollsBackLeavesNothingBehind() {
		String claim = container();

		StepVerifier
				.create(tx.transactional(claims.claim(claim, "user", UUID.randomUUID())
						.then(Mono.error(new IllegalStateException("adoption refused later in the transaction")))))
				.verifyError(IllegalStateException.class);

		assertThat(claims.claim(claim, "session", UUID.randomUUID()).block()).isEqualTo("session");
	}

	@Test
	void aClaimCannotBeUpdatedOrDeletedByTheRuntimeRole() {
		String claim = container();
		claims.claim(claim, "user", UUID.randomUUID()).block();

		StepVerifier.create(db.sql("DELETE FROM runtime.ca_key_claim WHERE claim = :c").bind("c", claim).then())
				.verifyError();
		StepVerifier.create(
				db.sql("UPDATE runtime.ca_key_claim SET ca_kind = 'session' WHERE claim = :c").bind("c", claim).then())
				.verifyError();
		assertThat(claims.claim(claim, "session", UUID.randomUUID()).block()).isEqualTo("user");
	}

	/** Not even the schema owner: the write-once trigger refuses it. */
	@Test
	void aClaimCannotBeUpdatedDeletedOrTruncatedByTheOwnerEither() {
		String claim = container();
		claims.claim(claim, "user", UUID.randomUUID()).block();
		DatabaseClient owner = ownerClient();

		StepVerifier.create(owner.sql("DELETE FROM runtime.ca_key_claim WHERE claim = :c").bind("c", claim).then())
				.verifyErrorMatches(error -> error.getMessage().contains("write-once"));
		StepVerifier
				.create(owner.sql("UPDATE runtime.ca_key_claim SET ca_kind = 'session' WHERE claim = :c")
						.bind("c", claim).then())
				.verifyErrorMatches(error -> error.getMessage().contains("write-once"));
		StepVerifier.create(owner.sql("TRUNCATE runtime.ca_key_claim").then())
				.verifyErrorMatches(error -> error.getMessage().contains("write-once"));
	}

	@Test
	void aMalformedClaimOrKindIsRefusedByTheSchema() {
		StepVerifier.create(claims.claim("anything", "user", UUID.randomUUID())).verifyError();
		StepVerifier.create(claims.claim(container(), "breakglass", UUID.randomUUID())).verifyError();
	}
}
