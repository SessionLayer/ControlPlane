package io.sessionlayer.controlplane.ca.backend;

import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.SignerCapabilities;
import io.sessionlayer.controlplane.ca.sign.EcdsaSignatures;
import java.security.interfaces.ECPublicKey;

/**
 * The raw-signer seam: to-be-signed bytes in, a <b>normalized</b> ECDSA
 * {@code (r, s)} out. Each backend converts its native shape (Java/KMS DER,
 * Azure P1363) so the shared assembler is backend-agnostic.
 *
 * <p>
 * Implementations MUST fail closed (throw), never return a wrong or empty
 * signature. The Vault SSH-engine path does not use this seam (it returns a
 * signed cert directly).
 */
public interface SignerBackend {

	CaKeyType keyType();

	ECPublicKey publicKey();

	SignerCapabilities capabilities();

	EcdsaSignatures.RS sign(byte[] toBeSigned);
}
