package io.sessionlayer.controlplane.data.runtime;

import java.util.UUID;
import org.springframework.data.r2dbc.repository.Modifying;
import org.springframework.data.r2dbc.repository.Query;
import org.springframework.data.repository.reactive.ReactiveCrudRepository;
import reactor.core.publisher.Mono;

public interface DeviceFlowRepository extends ReactiveCrudRepository<DeviceFlow, UUID> {

	Mono<DeviceFlow> findByDeviceCodeHash(String deviceCodeHash);

	Mono<DeviceFlow> findByUserCodeHash(String userCodeHash);

	/**
	 * Claims an authorized, unexpired flow's one pin token: 1 for the first caller,
	 * 0 for every later or racing one.
	 */
	@Modifying
	@Query("UPDATE runtime.device_flow SET pin_token_issued_at = now(), version = version + 1, updated_at = now() "
			+ "WHERE id = :id AND status = 'authorized' AND pin_token_issued_at IS NULL AND expires_at > now()")
	Mono<Integer> claimPinToken(UUID id);
}
