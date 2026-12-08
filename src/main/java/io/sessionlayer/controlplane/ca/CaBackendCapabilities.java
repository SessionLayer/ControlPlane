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
	 * What each backend's key can be. For a backend that signs, what it can sign.
	 * The key services sign ECDSA P-256 only: it is the curve every one of them
	 * offers (Azure Key Vault has no Ed25519, and the Vault/OpenBao SSH engine is
	 * used with an {@code ec}/256 CA), and the default the platform assembles. For
	 * {@link #EXTERNAL}, which never signs, the curves of the CA signatures the
	 * user-certificate verifier checks.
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
	 * Write-path gate, and the same predicate {@code CaSignerService.signerFor}
	 * asks before dispatch, so a backend/algorithm pair the API accepts and one a
	 * signer can be built for cannot become different sets. The contract enum and
	 * the {@code ca_config} CHECK admit only algorithms some backend can sign with;
	 * this narrows them to what the named backend can produce.
	 */
	public static void validate(String backend, String algorithm) {
		if (!forBackend(backend).supports(algorithm)) {
			throw new AlgorithmNotSupported(backend, algorithm);
		}
	}
}
