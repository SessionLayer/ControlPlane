package io.sessionlayer.controlplane.data.runtime;

import java.time.Instant;
import java.util.UUID;
import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

public interface AccessLockRepository extends ReactiveCrudRepository<AccessLock, UUID> {

	Flux<AccessLock> findByMode(String mode);

	/**
	 * Every lock that never expires or had not yet expired at {@code cutoff}: the
	 * exact complement of {@link #deleteExpiredBefore(Instant)} for the same
	 * cutoff.
	 */
	@Query("SELECT * FROM runtime.access_lock WHERE expires_at IS NULL OR expires_at >= :cutoff")
	Flux<AccessLock> findNotExpiredBefore(Instant cutoff);

	@Modifying
	@Query("DELETE FROM runtime.access_lock WHERE expires_at IS NOT NULL AND expires_at < :cutoff")
	Mono<Integer> deleteExpiredBefore(Instant cutoff);
}
