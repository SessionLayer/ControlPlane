package io.sessionlayer.controlplane.ca.backend.external;

import io.sessionlayer.controlplane.ca.CaBackendCapabilities;
import io.sessionlayer.controlplane.ca.CaKeyProvisioner;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterial;
import io.sessionlayer.controlplane.usercert.UserCertKeyIds;
import org.springframework.stereotype.Component;

/**
 * Adopts a trust-only external user CA: a CA the Control Plane never signs
 * through, such as step-ca or a Vault SSH engine it holds no credentials for.
 * The key reference is the CA's public key itself, so adoption reads nothing
 * from anywhere. It pins that key in {@code ca_key_material}, with no private
 * half, and the rotation that persists it claims the key for the user kind
 * (CaKeyClaims), so it can never also become the session or host CA's key.
 *
 * <p>
 * Refuses anything but the user kind - the session and host CAs sign, and an
 * external CA signs nothing here - and refuses until the key-id mapping is
 * configured, because a certificate the external CA issued is resolved through
 * it and never by its key id verbatim.
 */
@Component
public class ExternalCaProvisioner implements CaKeyProvisioner {

	private final UserCertKeyIds keyIds;

	public ExternalCaProvisioner(UserCertKeyIds keyIds) {
		this.keyIds = keyIds;
	}

	@Override
	public String backend() {
		return CaBackendCapabilities.EXTERNAL;
	}

	@Override
	public Provisioned provision(Request request) {
		if (!"user".equals(request.caKind())) {
			throw new KeyRefused("an external CA can back only the user CA: the " + request.caKind()
					+ " CA signs, and the Control Plane never signs through an external CA");
		}
		if (!keyIds.external().configured()) {
			throw new KeyRefused("a user CA on the external backend needs " + keyIds.external().patternProperty()
					+ ": the key id of a certificate the external CA issued is mapped to an identity through it,"
					+ " never taken verbatim");
		}
		ExternalCaKey key;
		try {
			key = ExternalCaKey.parse(request.keyReference());
		} catch (ExternalCaKey.InvalidKey invalid) {
			throw new KeyRefused(invalid.getMessage());
		}
		if (request.algorithm() != null && !key.algorithmId().equals(request.algorithm())) {
			throw new KeyRefused("the external CA key is " + key.keyType().keyTypeName() + " (" + key.algorithmId()
					+ "), not " + request.algorithm());
		}
		CaConfig config = CaConfig.create(request.caName(), request.caKind(), backend(), key.line(), key.algorithmId(),
				request.rotationState(), "default");
		CaKeyMaterial material = CaKeyMaterial.createExternal(config.id(), request.caName(),
				key.publicKey().getEncoded(), key.keyType().keyTypeName(), null);
		return new Provisioned(config, material);
	}
}
