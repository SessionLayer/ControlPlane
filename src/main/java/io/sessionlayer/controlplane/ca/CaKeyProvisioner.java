package io.sessionlayer.controlplane.ca;

import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterial;
import java.util.Optional;

public interface CaKeyProvisioner {

	String backend();

	Provisioned provision(Request request);

	/**
	 * The container in the key service that holds the referenced key and could
	 * hold, or be switched to, others - for a Vault mount, every issuer on it. Two
	 * CA kinds must never share one. Empty for a backend whose reference names
	 * exactly one key.
	 */
	default Optional<String> keyContainer(String keyReference) {
		return Optional.empty();
	}

	record Request(String caKind, String caName, String rotationState, String keyReference, String algorithm) {
	}

	record Provisioned(CaConfig config, CaKeyMaterial material) {
	}

	/**
	 * The referenced key cannot back this CA: wrong type, a signing policy that
	 * would produce certificates outside the profile, or an unreadable service. An
	 * operator fixes it in the key service, not the request, so it is a conflict
	 * rather than a malformed request. The message names what to fix and carries no
	 * text the key service returned.
	 */
	final class KeyRefused extends RuntimeException {
		public KeyRefused(String message) {
			super(message);
		}

		public KeyRefused(String message, Throwable cause) {
			super(message, cause);
		}
	}
}
