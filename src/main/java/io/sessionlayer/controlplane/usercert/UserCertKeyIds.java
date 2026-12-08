package io.sessionlayer.controlplane.usercert;

/**
 * The key-id mappings for the user-CA backends whose certificates the Control
 * Plane does not sign: a certificate from a Vault-backed or external user CA
 * names its subject however that CA is configured to, so its key id goes
 * through the operator's mapping. A certificate from a CA the Control Plane
 * signs with itself ({@code local}, or a key service it holds) is taken as it
 * is.
 */
public record UserCertKeyIds(KeyIdMapping vault, KeyIdMapping external) {

	/**
	 * The mapping a certificate from a user CA on {@code backend} goes through, or
	 * {@code null} when its key id is taken verbatim.
	 */
	public KeyIdMapping forBackend(String backend) {
		return switch (backend) {
			case "vault" -> vault;
			case "external" -> external;
			default -> null;
		};
	}
}
