package io.sessionlayer.controlplane.oidc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sessionlayer.controlplane.ca.backend.local.KekProvider;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class StateDerivationTest {

	private static final String KEK_A = base64("a-real-32-byte-production-kek!!!");
	private static final String KEK_B = base64("a-different-32-byte-prod-kek!!!!");
	private static final String STATE = "state-from-replica-a";

	/**
	 * The defect this replaces: unset, the key was random per process, so the
	 * replica completing a sign-in derived a different verifier and nonce than the
	 * replica that began it. Two instances here stand for two replicas, and for one
	 * replica either side of a restart.
	 */
	@Test
	void twoReplicasSharingAKekDeriveTheSameVerifierAndNonce() {
		StateDerivation first = derivation(null, KEK_A);
		StateDerivation second = derivation(null, KEK_A);

		assertThat(second.verifier(STATE)).isEqualTo(first.verifier(STATE));
		assertThat(second.nonce(STATE)).isEqualTo(first.nonce(STATE));
		assertThat(second.challenge(STATE)).isEqualTo(first.challenge(STATE));
	}

	@Test
	void aDifferentKekDerivesSomethingElse() {
		assertThat(derivation(null, KEK_B).nonce(STATE)).isNotEqualTo(derivation(null, KEK_A).nonce(STATE));
		assertThat(derivation(null, KEK_B).verifier(STATE)).isNotEqualTo(derivation(null, KEK_A).verifier(STATE));
	}

	@Test
	void aConfiguredKeyStillWinsOverTheKek() {
		String configured = base64("an-operator-chosen-state-key-32b");

		assertThat(derivation(configured, KEK_B).nonce(STATE)).isEqualTo(derivation(configured, KEK_A).nonce(STATE));
		assertThat(derivation(configured, KEK_A).nonce(STATE)).isNotEqualTo(derivation(null, KEK_A).nonce(STATE));
	}

	@Test
	void theStateKeyIsSeparatedFromTheMachineTokenKey() {
		KekProvider kek = new KekProvider(KEK_A, null, false);
		byte[] stateKey = kek.newKek().derive("sessionlayer/oidc-state-derivation/v1", 32);
		byte[] machineKey = kek.newKek().derive("sessionlayer/machine-token-signing/v1", 32);

		assertThat(stateKey).hasSize(32).isNotEqualTo(machineKey)
				.isNotEqualTo("a-real-32-byte-production-kek!!!".getBytes(StandardCharsets.UTF_8));
	}

	@ParameterizedTest
	@ValueSource(strings = {"AA==", "c2hvcnQ=", "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZQ=="})
	void aConfiguredKeyShorterThan32BytesRefusesToStart(String shortKey) {
		assertThatThrownBy(() -> derivation(shortKey, KEK_A)).isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("at least 32");
	}

	@Test
	void aConfiguredKeyThatIsNotBase64RefusesToStartWithoutEchoingIt() {
		assertThatThrownBy(() -> derivation("REPLACE-ME-oidc-state-hmac-key", KEK_A))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("not base64")
				.hasMessageNotContaining("REPLACE-ME");
	}

	@Test
	void aConfiguredKeyOf32BytesIsAccepted() {
		assertThat(StateDerivation.decodeConfiguredKey(base64("an-operator-chosen-state-key-32b"))).hasSize(32);
	}

	@Test
	void theChallengeIsTheS256OfTheVerifier() throws Exception {
		StateDerivation derivation = derivation(null, KEK_A);
		byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
				.digest(derivation.verifier(STATE).getBytes(StandardCharsets.US_ASCII));

		assertThat(derivation.challenge(STATE))
				.isEqualTo(Base64.getUrlEncoder().withoutPadding().encodeToString(digest));
	}

	private static StateDerivation derivation(String configuredKey, String kekBase64) {
		OidcProperties properties = new OidcProperties();
		properties.setStateHmacKey(configuredKey);
		return new StateDerivation(properties, new KekProvider(kekBase64, null, false));
	}

	private static String base64(String raw) {
		return Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
	}
}
