package io.sessionlayer.controlplane.recording;

import static org.assertj.core.api.Assertions.assertThat;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.HexFormat;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.junit.jupiter.api.Test;

class CustomerPublicKeysTest {

	@Test
	void ecP256PublicKeyIsValidForEcies() throws Exception {
		byte[] der = ec().getPublic().getEncoded();
		assertThat(CustomerPublicKeys.isValid(der, "ecies_p256")).isTrue();
	}

	// The data plane never implemented RSA-OAEP sealing; the value is gone from the
	// contract, and neither the algorithm nor an RSA key is valid any more.
	@Test
	void rsaIsNeitherASealAlgorithmNorAValidKey() throws Exception {
		byte[] rsaKey = rsa().getPublic().getEncoded();
		assertThat(CustomerPublicKeys.isValid(rsaKey, "rsa_oaep_sha256")).isFalse();
		assertThat(CustomerPublicKeys.isValid(rsaKey, "ecies_p256")).isFalse();
		assertThat(CustomerPublicKeys.isValid(ec().getPublic().getEncoded(), "rsa_oaep_sha256")).isFalse();
	}

	// SLREC2 4.2: the 26-byte named-curve prefix, then 04 || X || Y.
	@Test
	void theStandardEncodingOfAP256KeyIsCanonical() throws Exception {
		byte[] der = ec().getPublic().getEncoded();
		assertThat(der).hasSize(91);
		assertThat(HexFormat.of().formatHex(der, 0, 27))
				.isEqualTo("3059301306072a8648ce3d020106082a8648ce3d03010703420004");
		assertThat(CustomerPublicKeys.isCanonical(der)).isTrue();
	}

	// A compressed point and a non-minimal length are valid encodings of the same
	// key with different bytes, so their SHA-256 would not be the kid.
	@Test
	void otherEncodingsOfTheSameKeyAreNotCanonical() throws Exception {
		ECPublicKey key = (ECPublicKey) ec().getPublic();
		byte[] canonical = key.getEncoded();

		byte[] compressed = new SubjectPublicKeyInfo(
				new AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, X9ObjectIdentifiers.prime256v1),
				compressedPoint(key)).getEncoded("DER");
		assertThat(CustomerPublicKeys.isCanonical(compressed)).isFalse();

		byte[] longFormLength = new byte[canonical.length + 1];
		longFormLength[0] = 0x30;
		longFormLength[1] = (byte) 0x81;
		System.arraycopy(canonical, 1, longFormLength, 2, canonical.length - 1);
		assertThat(CustomerPublicKeys.isCanonical(longFormLength)).isFalse();
		assertThat(CustomerPublicKeys.isCanonical(null)).isFalse();
	}

	// kid = SHA-256(CANONICAL_SPKI): for a canonical key it is the SHA-256 of the
	// submitted bytes, which is what the customer-key fingerprint publishes.
	@Test
	void kidIsTheSha256OfTheCanonicalEncoding() throws Exception {
		byte[] der = ec().getPublic().getEncoded();
		String expected = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(der));
		assertThat(CustomerPublicKeys.kid(der)).isEqualTo(expected).matches("^[0-9a-f]{64}$");
	}

	@Test
	void aPrivateKeyIsRejected() throws Exception {
		byte[] pkcs8 = ec().getPrivate().getEncoded();
		assertThat(CustomerPublicKeys.isValid(pkcs8, "ecies_p256")).isFalse();
	}

	// secp256k1 and brainpoolP256r1 share P-256's 256-bit field, so a field-size
	// check accepts them -- and the Gateway's sealer, which is P-256 by crate,
	// then refuses every session (strict) or records none of them (strict off).
	@Test
	void aDifferentCurveOnTheSameFieldSizeIsRejected() throws Exception {
		assertThat(CustomerPublicKeys.isValid(namedCurve("secp256k1").getPublic().getEncoded(), "ecies_p256"))
				.isFalse();
		assertThat(CustomerPublicKeys.isValid(namedCurve("brainpoolP256r1").getPublic().getEncoded(), "ecies_p256"))
				.isFalse();
	}

	@Test
	void largerCurvesAreRejected() throws Exception {
		assertThat(CustomerPublicKeys.isValid(namedCurve("secp384r1").getPublic().getEncoded(), "ecies_p256"))
				.isFalse();
		assertThat(CustomerPublicKeys.isValid(namedCurve("secp521r1").getPublic().getEncoded(), "ecies_p256"))
				.isFalse();
	}

	@Test
	void garbageAndEmptyAreRejected() {
		assertThat(CustomerPublicKeys.isValid("not-a-key".getBytes(), "ecies_p256")).isFalse();
		assertThat(CustomerPublicKeys.isValid(new byte[0], "ecies_p256")).isFalse();
		assertThat(CustomerPublicKeys.isValid(null, "ecies_p256")).isFalse();
	}

	private static KeyPair ec() throws Exception {
		return namedCurve("secp256r1");
	}

	// BouncyCastle explicitly, because SunEC cannot GENERATE these curves. It
	// parses them happily -- a secp256k1 or brainpoolP256r1 SPKI comes back from
	// SunEC's KeyFactory as an ECPublicKey with a 256-bit field, which is exactly
	// why a field-size check accepted them and why the named-curve OID check is
	// not redundant.
	private static KeyPair namedCurve(String curve) throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", new BouncyCastleProvider());
		generator.initialize(new ECGenParameterSpec(curve));
		return generator.generateKeyPair();
	}

	private static KeyPair rsa() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		return generator.generateKeyPair();
	}

	private static byte[] compressedPoint(ECPublicKey key) {
		byte[] x = key.getW().getAffineX().toByteArray();
		byte[] out = new byte[33];
		out[0] = (byte) (key.getW().getAffineY().testBit(0) ? 0x03 : 0x02);
		int length = Math.min(x.length, 32);
		System.arraycopy(x, x.length - length, out, 33 - length, length);
		return out;
	}
}
