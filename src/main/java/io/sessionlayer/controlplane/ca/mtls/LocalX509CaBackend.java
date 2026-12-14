package io.sessionlayer.controlplane.ca.mtls;

import java.security.PrivateKey;
import java.security.cert.X509Certificate;

/**
 * Signs leaf certificates with an in-memory ECDSA CA key decrypted from its
 * KEK-wrapped form (mirrors {@code LocalCaBackend}). The JCA {@link PrivateKey}
 * cannot be zeroized, so resident-key exposure is inherent; production SHOULD
 * use a cloud X.509 backend behind {@link X509CaBackend}.
 */
public final class LocalX509CaBackend implements X509CaBackend {

	private final X509Certificate caCertificate;
	private final PrivateKey caPrivateKey;

	public LocalX509CaBackend(X509Certificate caCertificate, PrivateKey caPrivateKey) {
		this.caCertificate = caCertificate;
		this.caPrivateKey = caPrivateKey;
	}

	@Override
	public X509Certificate caCertificate() {
		return caCertificate;
	}

	@Override
	public X509Certificate issueLeaf(LeafCertificateSpec spec) {
		return X509Certificates.issueLeaf(caCertificate, caPrivateKey, spec);
	}
}
