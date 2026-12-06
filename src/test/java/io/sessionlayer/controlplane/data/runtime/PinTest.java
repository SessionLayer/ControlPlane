package io.sessionlayer.controlplane.data.runtime;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

class PinTest {

	private static final Instant IN_AN_HOUR = Instant.now().plusSeconds(3600);

	@Test
	void anUnrevokedPinIsReissuedInPlace() {
		Pin pin = Pin.create("SHA256:k", "alice", "10.0.0.1/32", List.of("deploy"), IN_AN_HOUR, Pin.KIND_AUTO);

		Pin reissued = pin.reissued("10.0.0.2/32", List.of("ops"), IN_AN_HOUR.plusSeconds(60), Pin.KIND_AUTO);

		assertThat(reissued.id()).isEqualTo(pin.id());
		assertThat(reissued.sourceCidr()).isEqualTo("10.0.0.2/32");
		assertThat(reissued.revokedAt()).isNull();
	}

	// No path can revive a revoked pin: a later pin of the key is a new row.
	@Test
	void aRevokedPinIsNeverReissued() {
		Pin revoked = Pin.create("SHA256:k", "alice", "10.0.0.1/32", List.of("deploy"), IN_AN_HOUR, Pin.KIND_AUTO)
				.revoked(Instant.now());

		assertThatThrownBy(() -> revoked.reissued("10.0.0.1/32", List.of("deploy"), IN_AN_HOUR, Pin.KIND_AUTO))
				.isInstanceOf(IllegalStateException.class);
		assertThatThrownBy(() -> revoked.reissued("10.0.0.1/32", List.of("deploy"), IN_AN_HOUR, Pin.KIND_ADMIN))
				.isInstanceOf(IllegalStateException.class);
	}
}
