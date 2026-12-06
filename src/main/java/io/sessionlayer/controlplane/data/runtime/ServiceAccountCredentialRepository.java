package io.sessionlayer.controlplane.data.runtime;

import java.time.Instant;
import java.util.UUID;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

public interface ServiceAccountCredentialRepository extends ReactiveCrudRepository<ServiceAccountCredential, UUID> {

	Flux<ServiceAccountCredential> findByServiceAccountId(UUID serviceAccountId);

	Flux<ServiceAccountCredential> findByServiceAccountIdAndStatus(UUID serviceAccountId, String status);

	Mono<ServiceAccountCredential> findBySecretHashAndStatus(String secretHash, String status);

	@Query("SELECT count(*) FROM runtime.service_account_credential WHERE status = 'active' AND not_after > :from"
			+ " AND not_after <= :until")
	Mono<Long> countExpiringBetween(Instant from, Instant until);
}
