package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.env.MockEnvironment;

class ClientAddressConfigurationTest {

	@ParameterizedTest
	@ValueSource(strings = {"none", "NONE", "framework"})
	void strategiesThatLeaveTheHeadersToTheControlPlaneStart(String strategy) {
		MockEnvironment environment = new MockEnvironment().withProperty("server.forward-headers-strategy", strategy);

		assertThatCode(() -> ClientAddressConfiguration.refuseNativeForwarding(environment)).doesNotThrowAnyException();
	}

	@ParameterizedTest
	@ValueSource(strings = {"native", "NATIVE", ""})
	void nativeForwardingWhichTrustsEveryPeerIsRefused(String strategy) {
		MockEnvironment environment = new MockEnvironment().withProperty("server.forward-headers-strategy", strategy);

		assertThatThrownBy(() -> ClientAddressConfiguration.refuseNativeForwarding(environment))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("sessionlayer.web.trusted-proxies");
	}

	/** Boot picks {@code native} by itself on Kubernetes when this is unset. */
	@Test
	void anUnsetStrategyIsRefused() {
		assertThatThrownBy(() -> ClientAddressConfiguration.refuseNativeForwarding(new MockEnvironment()))
				.isInstanceOf(IllegalStateException.class);
	}
}
