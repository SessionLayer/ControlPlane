package io.sessionlayer.controlplane.ca;

import io.sessionlayer.controlplane.ca.backend.local.Kek;
import io.sessionlayer.controlplane.ca.backend.local.KekProvider;
import io.sessionlayer.controlplane.ca.backend.local.LocalCaBackend;
import io.sessionlayer.controlplane.ca.backend.local.LocalCaKeyStore;
import io.sessionlayer.controlplane.ca.cert.OpenSshCertificateAssembler;
import io.sessionlayer.controlplane.data.Uuids;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterial;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

@Component
public class LocalCaFactory implements CaKeyProvisioner {

	private static final Logger LOG = LoggerFactory.getLogger(LocalCaFactory.class);

	private final KekProvider kekProvider;
	private final LocalCaKeyStore keyStore;
	private final OpenSshCertificateAssembler assembler;
	private final CaConfigRepository caConfigs;
	// The CAs this process has already warned about. load() runs on every
	// signature, so warning there unconditionally repeated the line per signed
	// certificate and buried it.
	private final Set<UUID> warnedCas = ConcurrentHashMap.newKeySet();

	public LocalCaFactory(KekProvider kekProvider, LocalCaKeyStore keyStore, OpenSshCertificateAssembler assembler,
			CaConfigRepository caConfigs) {
		this.kekProvider = kekProvider;
		this.keyStore = keyStore;
		this.assembler = assembler;
		this.caConfigs = caConfigs;
	}

	/**
	 * Warns once at startup for every local CA still in use, so the warning is in
	 * the boot log whether or not anything is signed. Fire-and-forget: a slow or
	 * failed read must not hold up or abort startup, and the first signature still
	 * warns for a CA this missed.
	 */
	@EventListener(ApplicationReadyEvent.class)
	public void warnForLocalCasAtStartup() {
		caConfigs.findAll().filter(config -> "local".equals(config.backend()))
				.filter(config -> !"expired".equals(config.rotationState()))
				.subscribe(config -> warnOnce(config.id(), config.caKind()),
						error -> LOG.warn("could not list local CAs for the startup warning: {}", error.toString()));
	}

	@Override
	public String backend() {
		return "local";
	}

	@Override
	public Provisioned provision(Request request) {
		return create(request.caKind(), request.caName(), request.rotationState(), request.algorithm());
	}

	public Provisioned create(String kind, String name, String rotationState, String algorithm) {
		CaKeyType keyType = CaKeyType.fromAlgorithmId(algorithm);
		UUID configId = Uuids.v7();
		warnOnce(configId, kind);
		byte[] aad = aad(configId, keyType.keyTypeName(), kekProvider.reference());
		Kek kek = kekProvider.newKek();
		LocalCaKeyStore.GeneratedKey generated;
		try {
			generated = keyStore.generate(keyType, kek, aad);
		} finally {
			kek.destroy();
		}
		CaConfig config = new CaConfig(configId, name, kind, "local", "local:" + configId, keyType.algorithmId(),
				rotationState, "default", null, null, null);
		CaKeyMaterial material = CaKeyMaterial.create(configId, name, kekProvider.reference(),
				generated.wrapped().ciphertext(), generated.wrapped().iv(), generated.publicKeyX509(),
				keyType.keyTypeName());
		return new Provisioned(config, material);
	}

	/**
	 * The AAD binding a wrapped CA key to its row: {@code caConfigId | keyType |
	 * kekReference}. Identical on wrap (generate) and unwrap (load), so a wrapped
	 * blob cannot be lifted into a different CA's row (cross-CA substitution).
	 */
	private static byte[] aad(UUID caConfigId, String keyTypeName, String kekReference) {
		return (caConfigId + "|" + keyTypeName + "|" + kekReference).getBytes(java.nio.charset.StandardCharsets.UTF_8);
	}

	public String publicAuthorizedKey(CaConfig config, CaKeyMaterial material) {
		try {
			CaKeyType keyType = CaKeyType.fromAlgorithmId(config.algorithm());
			var publicKey = (java.security.interfaces.ECPublicKey) java.security.KeyFactory.getInstance("EC")
					.generatePublic(new java.security.spec.X509EncodedKeySpec(material.publicKey()));
			return io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys.toAuthorizedKey(publicKey, keyType,
					config.name());
		} catch (Exception e) {
			throw new IllegalStateException("failed to read CA public key for " + config.name(), e);
		}
	}

	public SshCertSigner load(CaConfig config, CaKeyMaterial material) {
		warnOnce(config.id(), config.caKind());
		CaKeyType keyType = CaKeyType.fromAlgorithmId(config.algorithm());
		byte[] aad = aad(material.caConfigId(), material.keyType(), material.kekReference());
		Kek kek = kekProvider.newKek();
		try {
			LocalCaBackend backend = keyStore.load(keyType, kek, new Kek.Wrapped(material.iv(), material.wrappedKey()),
					material.publicKey(), aad);
			return new RawSignerCertSigner(backend, assembler);
		} finally {
			kek.destroy();
		}
	}

	// Once per CA per process: on generation, at startup, or on the first load of
	// a CA this process has not seen (one another replica generated), never per
	// signature. A restart only ever loads; the startup pass keeps the warning in
	// every boot log.
	private void warnOnce(UUID caConfigId, String kind) {
		if (!warnedCas.add(caConfigId)) {
			return;
		}
		if (kekProvider.isDevDefault()) {
			LOG.warn("SECURITY: the local CA KEK is the built-in DEV default (public constant) - set a real KEK "
					+ "(sessionlayer.ca.local.kek-base64 / env). This is dev/test ONLY.");
		}
		LOG.warn("local CA backend in use for the {} CA; production SHOULD use KMS/KeyVault/Vault so the CA "
				+ "private key is never in-process.", kind);
	}
}
