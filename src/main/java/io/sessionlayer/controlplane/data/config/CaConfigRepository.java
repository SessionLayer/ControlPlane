package io.sessionlayer.controlplane.data.config;

import java.util.UUID;
import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

public interface CaConfigRepository extends ReactiveCrudRepository<CaConfig, UUID> {

	Flux<CaConfig> findByCaKind(String caKind);

	Mono<CaConfig> findByCaKindAndRotationState(String caKind, String rotationState);

	Mono<CaConfig> findByName(String name);

	/**
	 * Deletes the CA only while it is still in {@code rotationState} at
	 * {@code version}, the state a caller checked: a CA promoted, drained or edited
	 * since is left alone, and the count is 0.
	 */
	@Modifying
	@Query("DELETE FROM config.ca_config WHERE id = :id AND rotation_state = :rotationState AND version = :version")
	Mono<Integer> deleteIfUnchanged(UUID id, String rotationState, long version);
}
