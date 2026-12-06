package io.sessionlayer.controlplane.ca.backend.vault;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class VaultSshKeyReferenceTest {

	@Test
	void splitsTheMountFromTheRoleAtTheLastRolesSegment() {
		VaultSshKeyReference reference = VaultSshKeyReference.parse("ssh-session/roles/session");

		assertThat(reference.mount()).isEqualTo("ssh-session");
		assertThat(reference.role()).isEqualTo("session");
		assertThat(reference.canonical()).isEqualTo("ssh-session/roles/session");
	}

	@Test
	void aMountMayHaveSeveralSegmentsIncludingOneNamedRoles() {
		VaultSshKeyReference reference = VaultSshKeyReference.parse("teams/roles/ssh/roles/inner.leg@prod");

		assertThat(reference.mount()).isEqualTo("teams/roles/ssh");
		assertThat(reference.role()).isEqualTo("inner.leg@prod");
	}

	@ParameterizedTest
	@NullAndEmptySource
	@ValueSource(strings = {" ", "session", "ssh-session", "ssh-session/session", "ssh-session/sign/session",
			"ssh-session/issue/session", "/roles/session", "ssh-session/roles/", "ssh-session/roles/a/b",
			"/ssh-session/roles/session", "ssh-session//x/roles/session", "../sys/roles/session",
			"ssh-session/../sys/roles/session", "ssh-session/./roles/session", "ssh-session/roles/..",
			"ssh-session/roles/.", "ssh session/roles/session", "ssh-session/roles/ses%2Fsion",
			"ssh-session/roles/ses?sion", "ssh-session/roles/ses#sion", "ssh-session/roles/ses\nsion",
			"https://vault/v1/ssh-session/roles/session"})
	void anythingElseIsRefused(String keyReference) {
		assertThatThrownBy(() -> VaultSshKeyReference.parse(keyReference))
				.isInstanceOf(VaultSshKeyReference.InvalidKeyReference.class);
	}

	@Test
	void anOverlongRoleIsRefused() {
		assertThatThrownBy(() -> VaultSshKeyReference.parse("ssh/roles/" + "r".repeat(129)))
				.isInstanceOf(VaultSshKeyReference.InvalidKeyReference.class);
	}
}
