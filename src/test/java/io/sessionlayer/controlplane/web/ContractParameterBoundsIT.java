package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.AbstractConfigApiIT;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;

/**
 * Every generated API interface is method-validated, so a parameter outside its
 * contract bounds must be the 400 problem the contract promises on every
 * operation, never a 500.
 */
class ContractParameterBoundsIT extends AbstractConfigApiIT {

	@Test
	void aLimitOutsideTheContractRangeIsABadRequest() {
		String token = tokenWith("svc-bounds-" + UUID.randomUUID(), PlatformPermissions.RBAC_READ);
		for (String limit : new String[]{"0", "201"}) {
			client.get().uri("/v1/roles?limit=" + limit).header("Authorization", "Bearer " + token).exchange()
					.expectStatus().isBadRequest().expectHeader()
					.contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON).expectBody().jsonPath("$.detail")
					.value(detail -> assertThat((String) detail).startsWith("limit: "));
		}
		client.get().uri("/v1/roles?limit=200").header("Authorization", "Bearer " + token).exchange().expectStatus()
				.isOk();
	}

	@Test
	void anOverlongQueryParameterIsABadRequest() {
		String token = tokenWith("svc-bounds-" + UUID.randomUUID(), PlatformPermissions.AUDIT_READ);
		String cursor = "c".repeat(513);
		client.get().uri("/v1/session-leases?cursor=" + cursor).header("Authorization", "Bearer " + token).exchange()
				.expectStatus().isBadRequest().expectHeader()
				.contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON).expectBody().jsonPath("$.detail")
				.value(detail -> assertThat((String) detail).isEqualTo("cursor: size must be between 0 and 512"));
	}
}
