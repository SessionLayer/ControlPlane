package io.sessionlayer.controlplane.ca;

import java.time.Instant;
import java.util.Base64;

/**
 * A signed certificate as the CA produced it. {@code validAfter} and
 * {@code validBefore} are the bounds in the certificate itself: for a backend
 * that assembles the certificate in this process they equal the requested ones,
 * and for one that assembles it remotely (Vault) they are what the remote side
 * actually wrote.
 */
public record OpenSshCertificate(CaKeyType keyType, byte[] blob, String certificateLine, long serial, String keyId,
		Instant validAfter, Instant validBefore) {

	public String base64() {
		return Base64.getEncoder().encodeToString(blob);
	}
}
