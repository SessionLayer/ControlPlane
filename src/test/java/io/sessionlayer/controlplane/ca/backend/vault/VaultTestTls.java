package io.sessionlayer.controlplane.ca.backend.vault;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

/**
 * A throwaway self-signed TLS server identity, generated at run time so no key
 * material is ever committed. The certificate doubles as the CA bundle a client
 * is configured with ({@code sessionlayer.ca.vault.tls.ca-file}).
 */
public final class VaultTestTls {

	private VaultTestTls() {
	}

	public record Identity(SSLContext serverContext, X509Certificate certificate) {

		/** The certificate as a PEM file, the shape an operator's CA bundle has. */
		public Path writePem(Path directory) {
			try {
				String pem = "-----BEGIN CERTIFICATE-----\n"
						+ Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
								.encodeToString(certificate.getEncoded())
						+ "\n-----END CERTIFICATE-----\n";
				Path file = Files.createTempFile(directory, "vault-ca-", ".pem");
				Files.writeString(file, pem, StandardCharsets.US_ASCII);
				return file;
			} catch (IOException e) {
				throw new UncheckedIOException(e);
			} catch (Exception e) {
				throw new IllegalStateException(e);
			}
		}
	}

	/** A leaf for {@code 127.0.0.1} and {@code localhost}. */
	public static Identity forLoopback() {
		return generate(new GeneralName(GeneralName.iPAddress, "127.0.0.1"),
				new GeneralName(GeneralName.dNSName, "localhost"));
	}

	/** A leaf naming only some other host, so loopback clients must refuse it. */
	public static Identity forOtherHost() {
		return generate(new GeneralName(GeneralName.dNSName, "vault.other.example"));
	}

	private static Identity generate(GeneralName... names) {
		try {
			KeyPair pair = FakeVaultSshEngine.p256();
			Instant now = Instant.now();
			X500Name subject = new X500Name("CN=vault-test-server");
			JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(subject,
					BigInteger.valueOf(System.nanoTime()), Date.from(now.minus(Duration.ofHours(1))),
					Date.from(now.plus(Duration.ofHours(1))), subject, pair.getPublic());
			// A self-signed CA that is also the server leaf, so the one PEM is both
			// the trust anchor and the certificate PKIX validates.
			builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(true));
			builder.addExtension(Extension.extendedKeyUsage, false,
					new ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
			builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(names));
			X509Certificate certificate = new JcaX509CertificateConverter().getCertificate(
					builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(pair.getPrivate())));

			KeyStore keyStore = KeyStore.getInstance("PKCS12");
			keyStore.load(null, null);
			keyStore.setKeyEntry("server", pair.getPrivate(), new char[0], new X509Certificate[]{certificate});
			KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
			keyManagers.init(keyStore, new char[0]);
			SSLContext context = SSLContext.getInstance("TLS");
			context.init(keyManagers.getKeyManagers(), null, new SecureRandom());
			return new Identity(context, certificate);
		} catch (Exception e) {
			throw new IllegalStateException("failed to build a test TLS identity", e);
		}
	}
}
