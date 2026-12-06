package io.sessionlayer.controlplane.ca;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.sessionlayer.controlplane.ca.CaSignerService.NoSignerAvailable;
import io.sessionlayer.controlplane.ca.backend.aws.AwsKmsSignerFactory;
import io.sessionlayer.controlplane.ca.backend.azure.AzureKeyVaultSignerFactory;
import io.sessionlayer.controlplane.ca.backend.vault.VaultSshSignerFactory;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterialRepository;
import io.sessionlayer.controlplane.observability.SloMetrics;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

class CaSignerMetricsTest {

	@Test
	void noActiveSignerFailsClosedAndIsMeasuredUnavailable() {
		CaConfigRepository configs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory factory = mock(LocalCaFactory.class);
		when(configs.findByCaKindAndRotationState("session", "active")).thenReturn(Mono.empty());

		SimpleMeterRegistry registry = new SimpleMeterRegistry();
		@SuppressWarnings("unchecked")
		ObjectProvider<AzureKeyVaultSignerFactory> noAzureFactory = mock(ObjectProvider.class);
		@SuppressWarnings("unchecked")
		ObjectProvider<AwsKmsSignerFactory> noKmsFactory = mock(ObjectProvider.class);
		@SuppressWarnings("unchecked")
		ObjectProvider<VaultSshSignerFactory> noVaultFactory = mock(ObjectProvider.class);
		CaSignerService service = new CaSignerService(configs, keys, factory, new SloMetrics(registry), noAzureFactory,
				noKmsFactory, noVaultFactory, new SigningDeadline(Duration.ofSeconds(8)));

		StepVerifier.create(service.activeSigner("session")).expectError(NoSignerAvailable.class).verify();
		assertThat(registry.get("sessionlayer.ca.signer").tag("kind", "session").tag("source", "request")
				.tag("outcome", "unavailable").counter().count()).isEqualTo(1.0);

		// The health-probe poll is the SAME fail-closed but tagged source=probe, so it
		// never dilutes the request SLI.
		StepVerifier.create(service.activeSigner("session", SloMetrics.SOURCE_PROBE))
				.expectError(NoSignerAvailable.class).verify();
		assertThat(registry.get("sessionlayer.ca.signer").tag("kind", "session").tag("source", "probe")
				.tag("outcome", "unavailable").counter().count()).isEqualTo(1.0);
	}
}
