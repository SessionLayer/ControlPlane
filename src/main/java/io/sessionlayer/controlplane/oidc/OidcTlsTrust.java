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
 * With a PEM bundle configured ({@code sessionlayer.oidc.tls.ca-file} for the
 * sign-in IdP, {@code sessionlayer.agent-join.oidc.tls.ca-file} for the
 * workload issuer), an OIDC client trusts the certificates in that bundle and
 * nothing else, as for {@code sessionlayer.recording.worm.tls.ca-file}. Scoped
 * to that one client, so a private CA never widens the rest of the process's
 * trust.
 */
public final class OidcTlsTrust {

	static final String CA_FILE = "sessionlayer.oidc.tls.ca-file";

	private OidcTlsTrust() {
	}

	static TrustManagerFactory forProperties(OidcProperties properties) {
		return forBundle(CA_FILE, properties.getTls().getCaFile(), "sessionlayer.oidc.issuer", properties.getIssuer());
	}

	/**
	 * {@code null} when no bundle is configured. Refuses a bundle when
	 * {@code endpoint} (configured as {@code endpointSetting}) uses {@code http}:
	 * no TLS would be negotiated and the setting would only look like protection.
	 */
	public static TrustManagerFactory forBundle(String setting, String caFile, String endpointSetting,
			String endpoint) {
		if (caFile == null || caFile.isBlank()) {
			return null;
		}
		if (endpoint != null && !endpoint.isBlank() && "http".equalsIgnoreCase(URI.create(endpoint).getScheme())) {
			throw new IllegalStateException(
					setting + " is set but " + endpointSetting + " uses http, so no TLS would be negotiated with it");
		}
		try {
			TrustManagerFactory trust = TrustManagerFactory.getInstance("PKIX");
			trust.init(trustStore(setting, Path.of(caFile.trim())));
			return trust;
		} catch (GeneralSecurityException e) {
			throw new IllegalStateException("could not build the TLS trust from " + setting, e);
		}
	}

	private static KeyStore trustStore(String setting, Path caFile) throws GeneralSecurityException {
		Collection<? extends Certificate> certificates;
		try (InputStream in = Files.newInputStream(caFile)) {
			certificates = CertificateFactory.getInstance("X.509").generateCertificates(in);
		} catch (IOException e) {
			throw new IllegalStateException(
					setting + " (" + caFile + ") could not be read (" + e.getClass().getSimpleName() + ")", e);
		}
		if (certificates.isEmpty()) {
			throw new IllegalStateException(setting + " (" + caFile + ") contains no PEM certificate");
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
