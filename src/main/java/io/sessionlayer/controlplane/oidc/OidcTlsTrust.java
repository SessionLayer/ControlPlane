package io.sessionlayer.controlplane.oidc;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.Collection;
import javax.net.ssl.TrustManagerFactory;

/**
 * The trust the identity provider's client verifies the IdP's certificate with
 * when {@code sessionlayer.oidc.tls.ca-file} names a PEM bundle: the
 * certificates in that bundle and nothing else, the same rule as
 * {@code sessionlayer.recording.worm.tls.ca-file}. Scoped to that one client,
 * so a private CA for the IdP never widens what the rest of the process trusts.
 */
final class OidcTlsTrust {

	static final String CA_FILE = "sessionlayer.oidc.tls.ca-file";

	private OidcTlsTrust() {
	}

	/**
	 * The trust for the configured bundle, or {@code null} when none is configured.
	 * Refuses a bundle with an {@code http} issuer, where no TLS would ever be
	 * negotiated and the setting would only look like protection.
	 */
	static TrustManagerFactory forProperties(OidcProperties properties) {
		String caFile = properties.getTls().getCaFile();
		if (caFile == null || caFile.isBlank()) {
			return null;
		}
		String issuer = properties.getIssuer();
		if (issuer != null && !issuer.isBlank() && "http".equalsIgnoreCase(URI.create(issuer).getScheme())) {
			throw new IllegalStateException(CA_FILE + " is set but sessionlayer.oidc.issuer uses http, "
					+ "so no TLS would be negotiated with the identity provider");
		}
		try {
			TrustManagerFactory trust = TrustManagerFactory.getInstance("PKIX");
			trust.init(trustStore(Path.of(caFile.trim())));
			return trust;
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException("could not build the identity provider's TLS trust from " + CA_FILE, e);
		}
	}

	private static KeyStore trustStore(Path caFile) throws GeneralSecurityException {
		Collection<? extends Certificate> certificates;
		try (InputStream in = Files.newInputStream(caFile)) {
			certificates = CertificateFactory.getInstance("X.509").generateCertificates(in);
		} catch (IOException e) {
			throw new IllegalStateException(
					CA_FILE + " (" + caFile + ") could not be read (" + e.getClass().getSimpleName() + ")", e);
		}
		if (certificates.isEmpty()) {
			throw new IllegalStateException(CA_FILE + " (" + caFile + ") contains no PEM certificate");
		}
		KeyStore store = KeyStore.getInstance(KeyStore.getDefaultType());
		try {
			store.load(null, null);
		} catch (IOException e) {
			throw new IllegalStateException("could not initialise an empty trust store", e);
		}
		int index = 0;
		for (Certificate certificate : certificates) {
			store.setCertificateEntry("oidc-ca-" + index++, certificate);
		}
		return store;
	}
}
