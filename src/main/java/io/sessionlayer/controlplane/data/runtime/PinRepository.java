package io.sessionlayer.controlplane.data.runtime;

import java.util.UUID;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

public interface PinRepository extends ReactiveCrudRepository<Pin, UUID> {

	/**
	 * The unrevoked pin for {fingerprint, identity}, expired or not: at most one,
	 * by {@code pin_live_fingerprint_identity}. Revoked rows are history and are
	 * never returned for reuse.
	 */
	@Query("SELECT * FROM runtime.pin WHERE fingerprint = :fingerprint AND identity = :identity"
			+ " AND revoked_at IS NULL")
	Mono<Pin> findUnrevokedByFingerprintAndIdentity(String fingerprint, String identity);

	Flux<Pin> findByIdentity(String identity);

	Flux<Pin> findByFingerprint(String fingerprint);

	@Query("SELECT EXISTS (SELECT 1 FROM runtime.pin WHERE fingerprint = :fingerprint AND revoked_at IS NULL"
			+ " AND expires_at > now())")
	Mono<Boolean> existsActiveByFingerprint(String fingerprint);

	@Query("""
			SELECT * FROM runtime.pin
			WHERE fingerprint = :fingerprint AND revoked_at IS NULL AND expires_at > now()
			  AND (source_cidr IS NULL OR (:sourceIp <> '' AND :sourceIp::inet <<= source_cidr::inet))""")
	Flux<Pin> findActiveByFingerprintForSource(String fingerprint, String sourceIp);
}
