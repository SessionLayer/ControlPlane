package io.sessionlayer.controlplane.ca.backend.vault;

import io.sessionlayer.controlplane.ca.cert.CertType;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The Control Plane's whole use of a Vault (or OpenBao) SSH secrets engine:
 * three reads and one {@code sign}. Production binds it to the HTTP API
 * ({@link VaultSshClient}); tests bind doubles.
 *
 * <p>
 * There is deliberately <b>no issue operation</b>. {@code POST /<mount>/sign/
 * <role>} certifies a public key the caller presents; {@code /issue/<role>}
 * would mint a key pair and hand back its private half. The Gateway generates
 * the inner-leg key pair and sends only the public key, so the Control Plane
 * never needs - and with this interface cannot obtain - an inner-leg private
 * key.
 *
 * <p>
 * Every method throws {@link VaultSshException} when Vault cannot be reached,
 * times out, or answers with anything but success.
 */
public interface VaultSshEngine {

	record SignRequest(CertType certType, String keyId, List<String> validPrincipals, long ttlSeconds,
			Map<String, String> criticalOptions, Set<String> extensions) {

		public SignRequest {
			validPrincipals = List.copyOf(validPrincipals);
			criticalOptions = Map.copyOf(criticalOptions);
			extensions = Set.copyOf(extensions);
		}
	}

	record SignedCertificate(String certificateLine) {
	}

	/**
	 * One issuer of a mount with several (OpenBao): its immutable id and its key.
	 */
	record Issuer(String id, String publicKeyLine) {
	}

	/** {@code GET /v1/<mount>/config/ca}: the mount's (default issuer's) CA key. */
	String caPublicKeyLine(String mount);

	/**
	 * {@code GET /v1/<mount>/issuer/<ref>}: one issuer's id and CA key, on servers
	 * with multiple SSH issuers per mount (OpenBao). {@code ref} may be a name or
	 * an id; the returned id is the one that cannot be re-pointed.
	 */
	Issuer readIssuer(String mount, String issuerRef);

	/** {@code GET /v1/<mount>/roles/<role>}. */
	VaultSshRole readRole(String mount, String role);

	/** {@code POST /v1/<mount>/sign/<role>}. */
	SignedCertificate sign(String mount, String role, String publicKeyOpenSshLine, SignRequest request);
}
