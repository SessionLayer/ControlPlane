package io.sessionlayer.controlplane.recording;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.ECPublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

public final class CustomerPublicKeys {

	public static final String SEAL_ECIES_P256 = "ecies_p256";

	private static final String EC_OID = X9ObjectIdentifiers.id_ecPublicKey.getId();

	private static final String P256_CURVE_OID = X9ObjectIdentifiers.prime256v1.getId();

	/**
	 * SLREC2 §4.2: the DER of SubjectPublicKeyInfo{id-ecPublicKey, secp256r1} up to
	 * and including the BIT STRING's unused-bits byte. The uncompressed point (0x04
	 * || X || Y) follows.
	 */
	private static final byte[] CANONICAL_P256_PREFIX = HexFormat.of()
			.parseHex("3059301306072a8648ce3d020106082a8648ce3d030107034200");

	private static final int COORDINATE_BYTES = 32;

	private CustomerPublicKeys() {
	}

	public static boolean isValid(byte[] der, String sealAlgorithm) {
		if (der == null || der.length == 0 || !SEAL_ECIES_P256.equals(sealAlgorithm)) {
			return false;
		}
		return p256(der) != null;
	}

	/**
	 * Whether {@code der} is exactly the canonical encoding of its own point
	 * (SLREC2 §4.2). A compressed point or a non-minimal DER that a lenient parser
	 * accepts is a valid key with a different byte string, and its SHA-256 would
	 * not be the key's SLREC2 kid.
	 */
	public static boolean isCanonical(byte[] der) {
		ECPublicKey key = der == null ? null : p256(der);
		return key != null && Arrays.equals(der, canonicalSpki(key));
	}

	/**
	 * The SLREC2 key identifier: lowercase hex SHA-256 of the canonical
	 * SubjectPublicKeyInfo of the decoded point, never of the received bytes.
	 */
	public static String kid(byte[] der) {
		ECPublicKey key = der == null ? null : p256(der);
		if (key == null) {
			throw new IllegalArgumentException("not a P-256 public key");
		}
		try {
			return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(canonicalSpki(key)));
		} catch (NoSuchAlgorithmException impossible) {
			throw new IllegalStateException(impossible);
		}
	}

	private static ECPublicKey p256(byte[] der) {
		try {
			SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.getInstance(ASN1Sequence.getInstance(der));
			if (!EC_OID.equals(spki.getAlgorithm().getAlgorithm().getId())) {
				return null;
			}
			// The NAMED CURVE, not the field size: secp256k1 and brainpoolP256r1 are also
			// 256-bit, and the Gateway's p256 crate cannot parse either. Accepting one here
			// means every session is refused (strict) or unrecorded (strict off) at the
			// first seal, with nothing in the API to explain it.
			if (!(spki.getAlgorithm().getParameters() instanceof ASN1ObjectIdentifier named)
					|| !P256_CURVE_OID.equals(named.getId())) {
				return null;
			}
			return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(der)) instanceof ECPublicKey ec
					? ec
					: null;
		} catch (Exception notAPublicKey) {
			return null;
		}
	}

	private static byte[] canonicalSpki(ECPublicKey key) {
		byte[] out = Arrays.copyOf(CANONICAL_P256_PREFIX, CANONICAL_P256_PREFIX.length + 1 + 2 * COORDINATE_BYTES);
		int at = CANONICAL_P256_PREFIX.length;
		out[at] = 0x04;
		writeCoordinate(key.getW().getAffineX(), out, at + 1);
		writeCoordinate(key.getW().getAffineY(), out, at + 1 + COORDINATE_BYTES);
		return out;
	}

	private static void writeCoordinate(BigInteger value, byte[] out, int offset) {
		byte[] magnitude = value.toByteArray();
		int length = Math.min(magnitude.length, COORDINATE_BYTES);
		System.arraycopy(magnitude, magnitude.length - length, out, offset + COORDINATE_BYTES - length, length);
	}
}
