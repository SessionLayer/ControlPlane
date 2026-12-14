package io.sessionlayer.controlplane.ca.backend.local;

import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.SignerCapabilities;
import io.sessionlayer.controlplane.ca.backend.SignerBackend;
import io.sessionlayer.controlplane.ca.sign.EcdsaSignatures;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;

/**
 * Signs with an in-memory ECDSA key decrypted from its KEK-wrapped form.
 *
 * <p>
 * <b>Production SHOULD use KMS/KeyVault/Vault.</b> A JCA {@link PrivateKey}
 * cannot be zeroized, so resident-key exposure is inherent to a local signer.
 */
public final class LocalCaBackend implements SignerBackend {

	private final CaKeyType keyType;
	private final PrivateKey privateKey;
	private final ECPublicKey publicKey;

	public LocalCaBackend(CaKeyType keyType, PrivateKey privateKey, ECPublicKey publicKey) {
		this.keyType = keyType;
		this.privateKey = privateKey;
		this.publicKey = publicKey;
	}

	@Override
	public CaKeyType keyType() {
		return keyType;
	}

	@Override
	public ECPublicKey publicKey() {
		return publicKey;
	}

	@Override
	public SignerCapabilities capabilities() {
		return SignerCapabilities.of(keyType);
	}

	@Override
	public EcdsaSignatures.RS sign(byte[] toBeSigned) {
		try {
			Signature signature = Signature.getInstance(keyType.signatureAlgorithm());
			signature.initSign(privateKey);
			signature.update(toBeSigned);
			return EcdsaSignatures.fromDer(signature.sign());
		} catch (Exception e) {
			throw new IllegalStateException("local CA signing failed", e);
		}
	}
}
