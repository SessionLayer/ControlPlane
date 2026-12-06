package io.sessionlayer.controlplane.ca.backend.vault;

import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.SshCertSigner;
import jakarta.annotation.PreDestroy;
import java.security.interfaces.ECPublicKey;
import java.time.Clock;
import java.time.Duration;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

/**
 * Builds {@link VaultCaCertSigner}s over one {@link VaultSshClient}. Present
 * only when {@code sessionlayer.ca.vault.enabled=true} - its absence as a bean
 * IS the "Vault support not configured" branch {@code CaSignerService} refuses
 * on, so a {@code vault} CA on an unconfigured Control Plane fails closed
 * rather than signing anywhere else.
 *
 * <p>
 * Building the client does no network I/O (an AppRole login happens on first
 * use), and neither does building a signer: only adoption and signing talk to
 * Vault. One client serves every mount and role, since both are per-request
 * path components; it owns a connection pool, so this bean closes it.
 */
@Component
@ConditionalOnBooleanProperty(name = "sessionlayer.ca.vault.enabled")
public class VaultSshSignerFactory implements AutoCloseable {

	private static final Logger LOG = LoggerFactory.getLogger(VaultSshSignerFactory.class);

	private final VaultSshClient client;
	private final String namespace;

	public VaultSshSignerFactory(VaultSshProperties properties, ObjectMapper json) {
		this.client = VaultSshClient.create(properties, json, Clock.systemUTC());
		this.namespace = properties.normalizedNamespace();
		String address = properties.normalizedAddress().toString();
		if (address.startsWith("http:")) {
			LOG.warn(
					"the Vault CA backend talks to {} over plaintext HTTP (sessionlayer.ca.vault."
							+ "allow-insecure-endpoint=true): the Vault token and every certificate request cross the"
							+ " network unprotected. Intended for a local dev server; do not run production this way.",
					address);
		} else {
			LOG.info("Vault CA backend enabled at {}", address);
		}
	}

	/**
	 * The longest one signature can take before the client gives up, when the token
	 * has to be fetched first: an AppRole login and the sign, each bounded by
	 * {@code timeout}. A cached token the server refuses costs one login and sign
	 * more; {@code SigningDeadline} cuts that path at its budget. It refuses a
	 * configuration where this outlives {@code sessionlayer.ca.sign-timeout}.
	 */
	public static Duration worstCase(Duration timeout) {
		return timeout.multipliedBy(2);
	}

	public VaultSshEngine engine() {
		return client;
	}

	/** The configured namespace without surrounding slashes, or {@code null}. */
	public String namespace() {
		return namespace;
	}

	public SshCertSigner signerFor(VaultSshKeyReference reference, CaKeyType keyType, ECPublicKey pinnedCaKey) {
		return new VaultCaCertSigner(keyType, client, reference, pinnedCaKey);
	}

	@PreDestroy
	@Override
	public void close() {
		client.close();
	}
}
