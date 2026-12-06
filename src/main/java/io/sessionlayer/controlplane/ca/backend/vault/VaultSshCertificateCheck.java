package io.sessionlayer.controlplane.ca.backend.vault;

import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.cert.CertificateParameters;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.ca.sign.EcdsaSignatures;
import io.sessionlayer.controlplane.ca.wire.SshReader;
import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Checks the certificate Vault returned against the one the Control Plane asked
 * for, field by field, before anything leaves this process.
 *
 * <p>
 * For the raw-signing backends the Control Plane assembles every byte it signs,
 * so the profile is correct by construction. Vault assembles the certificate
 * itself, from the request <b>and the role</b>: a role with
 * {@code default_extensions} adds extensions to a request that asked for none,
 * {@code allow_user_key_ids=false} replaces the key id, a
 * {@code not_before_duration} of Vault's default 30 s back-dates too little,
 * and a key replaced on the mount signs with a key no node trusts. Each of
 * those yields a certificate that is valid, signed, and wrong. Nothing here
 * trusts the role to be configured as documented; the certificate has to match
 * the request exactly, and be signed by the key pinned when the CA was adopted.
 */
final class VaultSshCertificateCheck {

	/** FR-CA-5: {@code valid_after} is back-dated between one and five minutes. */
	static final Duration MIN_BACKDATE = Duration.ofMinutes(1);
	static final Duration MAX_BACKDATE = Duration.ofMinutes(5);

	/**
	 * How far Vault's clock may sit from this process's. Vault derives both
	 * validity bounds from its own clock, so a skewed Vault shifts the whole
	 * window; NTP-synchronised hosts are well inside this.
	 */
	static final Duration MAX_CLOCK_SKEW = Duration.ofSeconds(30);

	private VaultSshCertificateCheck() {
	}

	/** The certificate failed a check; the reason is fixed text, never Vault's. */
	static final class Mismatch extends RuntimeException {
		Mismatch(String reason) {
			super(reason);
		}
	}

	record Verified(byte[] blob, long serial, Instant validAfter, Instant validBefore) {
	}

	/**
	 * @param certificateLine
	 *            {@code signed_key} as Vault returned it
	 * @param ttlSeconds
	 *            the {@code ttl} sent; Vault sets {@code valid_before} to its own
	 *            now plus exactly this
	 * @param sentAt
	 *            this process's clock just before the request was sent
	 * @param receivedAt
	 *            this process's clock just after the response arrived
	 */
	static Verified verify(String certificateLine, CaKeyType keyType, ECPublicKey subjectKey,
			CertificateParameters requested, long ttlSeconds, ECPublicKey pinnedCaKey, Instant sentAt,
			Instant receivedAt) {
		byte[] blob = decodeLine(certificateLine, keyType);
		try {
			return verifyBlob(blob, keyType, subjectKey, requested, ttlSeconds, pinnedCaKey, sentAt, receivedAt);
		} catch (Mismatch mismatch) {
			throw mismatch;
		} catch (RuntimeException malformed) {
			throw new Mismatch("the certificate is not a well-formed OpenSSH certificate");
		}
	}

	private static byte[] decodeLine(String certificateLine, CaKeyType keyType) {
		String[] parts = certificateLine == null ? new String[0] : certificateLine.trim().split("\\s+");
		if (parts.length < 2) {
			throw new Mismatch("the response is not an OpenSSH certificate line");
		}
		if (!keyType.certTypeName().equals(parts[0])) {
			throw new Mismatch("the certificate is not of type " + keyType.certTypeName());
		}
		try {
			return Base64.getDecoder().decode(parts[1]);
		} catch (IllegalArgumentException notBase64) {
			throw new Mismatch("the certificate line does not carry base64");
		}
	}

	private static Verified verifyBlob(byte[] blob, CaKeyType keyType, ECPublicKey subjectKey,
			CertificateParameters requested, long ttlSeconds, ECPublicKey pinnedCaKey, Instant sentAt,
			Instant receivedAt) {
		SshReader reader = new SshReader(blob);
		if (!keyType.certTypeName().equals(reader.readStringUtf8())) {
			throw new Mismatch("the certificate is not of type " + keyType.certTypeName());
		}
		reader.readString(); // nonce
		int certifiedKeyStart = reader.position();
		reader.readString(); // curve
		reader.readString(); // Q
		byte[] certifiedKey = Arrays.copyOfRange(blob, certifiedKeyStart, reader.position());
		if (!Arrays.equals(certifiedKey, SshEcdsaPublicKeys.encodeCurveAndPoint(subjectKey, keyType))) {
			throw new Mismatch("the certificate certifies a different public key than the one presented");
		}
		long serial = reader.readUint64();
		if (reader.readUint32() != requested.type().value()) {
			throw new Mismatch("the certificate is not a " + requested.type().name().toLowerCase(java.util.Locale.ROOT)
					+ " certificate");
		}
		if (!requested.keyId().equals(reader.readStringUtf8())) {
			throw new Mismatch("the certificate's key id is not the one requested: the role must set"
					+ " allow_user_key_ids=true");
		}
		requirePrincipals(reader.readString(), requested.principals());
		long validAfter = reader.readUint64();
		long validBefore = reader.readUint64();
		requireValidity(validAfter, validBefore, ttlSeconds, sentAt, receivedAt);
		if (!readCriticalOptions(reader.readString()).equals(requested.criticalOptions())) {
			throw new Mismatch("the certificate's critical options are not the ones requested: the role's"
					+ " default_critical_options must be empty");
		}
		if (!readExtensions(reader.readString()).equals(requested.extensions())) {
			throw new Mismatch("the certificate's extensions are not the ones granted: the role's"
					+ " default_extensions must be empty");
		}
		if (reader.readString().length != 0) {
			throw new Mismatch("the certificate's reserved field is not empty");
		}
		if (!Arrays.equals(reader.readString(), SshEcdsaPublicKeys.encode(pinnedCaKey, keyType))) {
			throw new Mismatch("the certificate is signed by a CA key other than the one pinned when this CA was"
					+ " adopted: the mount's key (or the role's issuer) changed; rotate the CA to adopt a new key");
		}
		int toBeSignedLength = reader.position();
		byte[] signature = reader.readString();
		if (reader.hasRemaining()) {
			throw new Mismatch("the certificate has trailing bytes");
		}
		if (!signatureVerifies(Arrays.copyOfRange(blob, 0, toBeSignedLength), signature, pinnedCaKey, keyType)) {
			throw new Mismatch("the certificate's signature does not verify against the pinned CA key");
		}
		return new Verified(blob, serial, Instant.ofEpochSecond(validAfter), Instant.ofEpochSecond(validBefore));
	}

	private static void requirePrincipals(byte[] field, List<String> requested) {
		SshReader reader = new SshReader(field);
		List<String> principals = new java.util.ArrayList<>();
		while (reader.hasRemaining()) {
			principals.add(reader.readStringUtf8());
		}
		// Vault sorts principals, so order is not compared; a duplicate or a missing
		// or extra name is.
		Set<String> unique = new HashSet<>(principals);
		if (unique.size() != principals.size() || principals.size() != requested.size()
				|| !unique.equals(new HashSet<>(requested))) {
			throw new Mismatch("the certificate's principals are not the ones requested");
		}
	}

	/**
	 * Vault sets {@code valid_before} to its now plus the requested TTL, and
	 * {@code valid_after} to its now minus the role's {@code not_before_duration},
	 * from the same clock reading. So its signing instant, and the back-dating it
	 * applied, are both exactly recoverable.
	 */
	private static void requireValidity(long validAfter, long validBefore, long ttlSeconds, Instant sentAt,
			Instant receivedAt) {
		if (validAfter < 0 || validBefore < 0 || validBefore <= validAfter) {
			throw new Mismatch("the certificate's validity window is empty or out of range");
		}
		long issuedAt = validBefore - ttlSeconds;
		if (issuedAt < sentAt.minus(MAX_CLOCK_SKEW).getEpochSecond()
				|| issuedAt > receivedAt.plus(MAX_CLOCK_SKEW).getEpochSecond() + 1) {
			throw new Mismatch("the certificate's validity does not match the requested TTL at the time it was"
					+ " requested: the role's max_ttl may be below the TTL, or Vault's clock is more than "
					+ MAX_CLOCK_SKEW.toSeconds() + "s from this host's");
		}
		long backdate = issuedAt - validAfter;
		if (backdate < MIN_BACKDATE.toSeconds() || backdate > MAX_BACKDATE.toSeconds()) {
			throw new Mismatch("the certificate is back-dated " + backdate + "s; it must be between "
					+ MIN_BACKDATE.toSeconds() + "s and " + MAX_BACKDATE.toSeconds()
					+ "s: set the role's not_before_duration (120s recommended)");
		}
	}

	private static Map<String, String> readCriticalOptions(byte[] field) {
		SshReader reader = new SshReader(field);
		Map<String, String> options = new TreeMap<>(CertificateParameters.BYTE_ORDER);
		while (reader.hasRemaining()) {
			String name = reader.readStringUtf8();
			byte[] data = reader.readString();
			String value = data.length == 0 ? "" : new SshReader(data).readStringUtf8();
			if (options.put(name, value) != null) {
				throw new Mismatch("the certificate repeats a critical option");
			}
		}
		return options;
	}

	private static Set<String> readExtensions(byte[] field) {
		SshReader reader = new SshReader(field);
		Set<String> extensions = new java.util.TreeSet<>(CertificateParameters.BYTE_ORDER);
		while (reader.hasRemaining()) {
			String name = reader.readStringUtf8();
			if (reader.readString().length != 0) {
				throw new Mismatch(
						"the certificate carries an extension with data; every granted extension is a" + " flag");
			}
			if (!extensions.add(name)) {
				throw new Mismatch("the certificate repeats an extension");
			}
		}
		return extensions;
	}

	private static boolean signatureVerifies(byte[] toBeSigned, byte[] signatureField, ECPublicKey caKey,
			CaKeyType keyType) {
		try {
			SshReader signature = new SshReader(signatureField);
			if (!keyType.keyTypeName().equals(signature.readStringUtf8())) {
				return false;
			}
			SshReader inner = new SshReader(signature.readString());
			BigInteger r = inner.readMpint();
			BigInteger s = inner.readMpint();
			if (inner.hasRemaining() || signature.hasRemaining() || r.signum() <= 0 || s.signum() <= 0) {
				return false;
			}
			Signature verifier = Signature.getInstance(keyType.signatureAlgorithm());
			verifier.initVerify(caKey);
			verifier.update(toBeSigned);
			return verifier.verify(EcdsaSignatures.toDer(new EcdsaSignatures.RS(r, s)));
		} catch (GeneralSecurityException | RuntimeException invalid) {
			return false;
		}
	}
}
