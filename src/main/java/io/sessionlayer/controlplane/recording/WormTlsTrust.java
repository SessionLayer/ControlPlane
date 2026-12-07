package io.sessionlayer.controlplane.recording;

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
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;

/**
 * The trust the WORM store's S3 client verifies the store's certificate with
 * when {@code sessionlayer.recording.worm.tls.ca-file} names a PEM bundle: the
 * certificates in that bundle and nothing else, the same rule as
 * {@code sessionlayer.ca.vault.tls.ca-file}. Scoped to this one client, so a
 * private CA for the store never widens what the rest of the process trusts.
 */
final class WormTlsTrust {

	static final String CA_FILE = "sessionlayer.recording.worm.tls.ca-file";

	private WormTlsTrust() {
	}

	/**
	 * The trust managers for the configured bundle, or {@code null} when none is
	 * configured. Refuses a bundle with an {@code http} endpoint, where no TLS
	 * would ever be negotiated and the setting would only look like protection.
	 */
	static TrustManager[] forProperties(WormProperties properties) {
		String caFile = properties.getTls().getCaFile();
		if (caFile == null || caFile.isBlank()) {
			return null;
		}
		String endpoint = properties.getEndpoint();
		if (endpoint != null && !endpoint.isBlank() && "http".equalsIgnoreCase(URI.create(endpoint).getScheme())) {
			throw new IllegalStateException(CA_FILE + " is set but sessionlayer.recording.worm.endpoint uses http, "
					+ "so no TLS would be negotiated with the store");
		}
		try {
			TrustManagerFactory trust = TrustManagerFactory.getInstance("PKIX");
			trust.init(trustStore(Path.of(caFile.trim())));
			return trust.getTrustManagers();
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException("could not build the TLS trust for the WORM store from " + CA_FILE, e);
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
			store.setCertificateEntry("worm-ca-" + index++, certificate);
		}
		return store;
	}
}
