package io.sessionlayer.controlplane.usercert;

/**
 * Key-id mappings for the user-CA backends the Control Plane does not sign: a
 * Vault-backed or external CA names its subject however it is configured to, so
 * its key id goes through the operator's mapping. A CA the Control Plane signs
 * with itself ({@code local}, or a key service it holds) is taken as is.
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
