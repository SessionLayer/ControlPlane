package io.sessionlayer.controlplane.mtls;

import io.sessionlayer.controlplane.support.RecordingVaultProxy;
import io.sessionlayer.controlplane.support.VaultDevServer;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/** The {@code vault} CA backend against HashiCorp Vault 2.2.2. */
class HashiCorpVaultCaBackendIT extends AbstractVaultCaBackendIT {

	private static final VaultDevServer VAULT = VaultDevServer.hashicorpVault();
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
