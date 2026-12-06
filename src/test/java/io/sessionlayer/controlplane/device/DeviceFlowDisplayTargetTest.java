package io.sessionlayer.controlplane.device;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class DeviceFlowDisplayTargetTest {

	@ParameterizedTest
	@ValueSource(strings = {"deploy", "web-01", "db.prod.example", "ops_user", "nöde-ü"})
	void anOrdinaryNameIsShown(String value) {
		assertThat(DeviceFlowService.displayable(value)).isEqualTo(value);
	}

	/**
	 * A bidirectional override (U+202E) or zero-width mark (U+200B) could make one
	 * target read as another; control characters could break the line.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"web\u202E10-bew", "web\u200B-01", "web\n01", "web\u000701", "web\u2028x", "", " "})
	void aNameThatCouldDisguiseItselfIsNotShown(String value) {
		assertThat(DeviceFlowService.displayable(value)).isNull();
	}

	@Test
	void aNameLongerThan255BytesIsNotShown() {
		assertThat(DeviceFlowService.displayable("n".repeat(255))).hasSize(255);
		assertThat(DeviceFlowService.displayable("n".repeat(256))).isNull();
		assertThat(DeviceFlowService.displayable("ü".repeat(128))).isNull(); // 256 bytes
		assertThat(DeviceFlowService.displayable(null)).isNull();
	}
}
