package io.sessionlayer.controlplane.mtls;

import io.sessionlayer.controlplane.support.RecordingVaultProxy;
import io.sessionlayer.controlplane.support.VaultDevServer;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** The {@code vault} CA backend against OpenBao 2.7.3. */
class OpenBaoCaBackendIT extends AbstractVaultCaBackendIT {

	private static final VaultDevServer VAULT = VaultDevServer.openBao();
	private static final RecordingVaultProxy PROXY = new RecordingVaultProxy(VAULT.address(), tempDirectory());

	@DynamicPropertySource
	static void vault(DynamicPropertyRegistry registry) {
		vaultProperties(registry, VAULT, PROXY);
	}

	@Override
	protected VaultDevServer vault() {
		return VAULT;
	}

	@Override
	protected RecordingVaultProxy proxy() {
		return PROXY;
	}
}
