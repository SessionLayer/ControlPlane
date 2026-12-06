package io.sessionlayer.controlplane.support;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.opentest4j.TestAbortedException;

class PrerequisitesTest {

	@Test
	void ciMarksPrerequisitesAsRequired() {
		assertThat(Prerequisites.requiredUnder("true")).isTrue();
		assertThat(Prerequisites.requiredUnder("TRUE")).isTrue();
		assertThat(Prerequisites.requiredUnder("1")).isTrue();
		assertThat(Prerequisites.requiredUnder(null)).isFalse();
		assertThat(Prerequisites.requiredUnder("")).isFalse();
		assertThat(Prerequisites.requiredUnder("false")).isFalse();
	}

	@Test
	void aMissingPrerequisiteFailsUnderCi() {
		assertThatThrownBy(() -> Prerequisites.require(false, "sshd not available", "true"))
				.isInstanceOf(AssertionError.class).hasMessageContaining("sshd not available");
	}

	@Test
	void aMissingPrerequisiteIsASkipOutsideCi() {
		assertThatThrownBy(() -> Prerequisites.require(false, "sshd not available", null))
				.isInstanceOf(TestAbortedException.class).hasMessageContaining("sshd not available");
	}

	@Test
	void anAvailablePrerequisiteNeitherFailsNorSkips() {
		assertThatCode(() -> Prerequisites.require(true, "sshd not available", "true")).doesNotThrowAnyException();
		assertThatCode(() -> Prerequisites.require(true, "sshd not available", null)).doesNotThrowAnyException();
	}
}
