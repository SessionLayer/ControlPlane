package io.sessionlayer.controlplane.ca;

public final class CaBackendCapabilities {

	/**
	 * The trust-only backend: an outside CA's public key, which the Control Plane
	 * trusts for user-certificate login and never signs with.
	 */
	public static final String EXTERNAL = "external";

	private CaBackendCapabilities() {
	}

	public static final class AlgorithmNotSupported extends RuntimeException {
		public AlgorithmNotSupported(String backend, String algorithm) {
			super("CA backend '" + backend + "' cannot produce algorithm '" + algorithm + "' (it signs "
					+ String.join(", ", forBackend(backend).algorithms().stream().sorted().toList()) + ")");
		}
	}

	/**
	 * What each backend's key can be. The key services sign ECDSA P-256 only: the
	 * curve all of them offer (Azure Key Vault has no Ed25519; the Vault/OpenBao
	 * SSH engine is used with an {@code ec}/256 CA) and the platform default. For
	 * {@link #EXTERNAL}, which never signs, the curves the user-certificate
	 * verifier checks.
	 */
	public static SignerCapabilities forBackend(String backend) {
		return switch (backend) {
			case "local", EXTERNAL ->
				SignerCapabilities.of(CaKeyType.ECDSA_NISTP256, CaKeyType.ECDSA_NISTP384, CaKeyType.ECDSA_NISTP521);
			case "aws_kms", "azure_keyvault", "vault" -> SignerCapabilities.of(CaKeyType.ECDSA_NISTP256);
			default -> throw new IllegalArgumentException("unknown CA backend: " + backend);
		};
	}

	/**
	 * Write-path gate; also the predicate {@code CaSignerService.signerFor} asks,
	 * so the pairs the API accepts and the pairs a signer can be built for cannot
	 * diverge. The contract enum and {@code ca_config} CHECK only admit algorithms
	 * some backend signs with; this narrows to the named backend.
	 */
	public static void validate(String backend, String algorithm) {
		if (!forBackend(backend).supports(algorithm)) {
			throw new AlgorithmNotSupported(backend, algorithm);
		}
	}
}
