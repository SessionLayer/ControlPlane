package io.sessionlayer.controlplane.ca.backend.external;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.ca.wire.SshWriter;
import java.math.BigInteger;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * An external CA's key arrives as text an operator pasted. Only a canonical
 * ECDSA key line on a supported curve becomes a trusted key, and the stored
 * form is the type and key alone, so what is published and what a certificate's
 * signature key is compared with are the same bytes.
 */
class ExternalCaKeyTest {

	private static ECPublicKey generate(CaKeyType keyType) throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
		generator.initialize(new ECGenParameterSpec(keyType.jcaCurve()));
		return (ECPublicKey) generator.generateKeyPair().getPublic();
	}

	private static String b64(byte[] bytes) {
		return Base64.getEncoder().encodeToString(bytes);
	}

	@ParameterizedTest
	@EnumSource(CaKeyType.class)
	void eachSupportedCurveParsesAndTheCommentIsNotKept(CaKeyType keyType) throws Exception {
		ECPublicKey publicKey = generate(keyType);
		String bare = SshEcdsaPublicKeys.toAuthorizedKey(publicKey, keyType, null);

		ExternalCaKey key = ExternalCaKey
				.parse("  " + SshEcdsaPublicKeys.toAuthorizedKey(publicKey, keyType, "step-ca user CA (prod)") + "\t ");

		assertThat(key.keyType()).isEqualTo(keyType);
		assertThat(key.algorithmId()).isEqualTo(keyType.algorithmId());
		assertThat(key.line()).isEqualTo(bare);
		assertThat(key.publicKey().getEncoded()).isEqualTo(publicKey.getEncoded());
	}

	@Test
	void keyTypeAndKeyMaySitOnTabs() throws Exception {
		ECPublicKey publicKey = generate(CaKeyType.ECDSA_NISTP256);
		String bare = SshEcdsaPublicKeys.toAuthorizedKey(publicKey, CaKeyType.ECDSA_NISTP256, null);

		assertThat(ExternalCaKey.parse(bare.replace(' ', '\t')).line()).isEqualTo(bare);
	}

	/**
	 * The verifier checks ECDSA CA signatures only, so an external CA on another
	 * key type would be trusted and still never resolve anyone: refused up front.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"ssh-ed25519", "ssh-rsa", "sk-ecdsa-sha2-nistp256@openssh.com",
			"sk-ssh-ed25519@openssh.com", "ecdsa-sha2-nistp256-cert-v01@openssh.com"})
	void anyKeyTypeButEcdsaIsRefused(String keyType) {
		String line = keyType + " " + b64(new SshWriter().writeString(keyType).writeString(new byte[32]).toByteArray());

		assertThatThrownBy(() -> ExternalCaKey.parse(line)).isInstanceOf(ExternalCaKey.InvalidKey.class)
				.hasMessageContaining("must be ECDSA").hasMessageContaining("'" + keyType + "'");
	}

	@ParameterizedTest
	@ValueSource(strings = {"cert-authority ", "@cert-authority * ", "from=\"10.0.0.0/8\" "})
	void anAuthorizedKeysOrKnownHostsPrefixIsRefused(String prefix) throws Exception {
		String line = prefix + SshEcdsaPublicKeys.toAuthorizedKey(generate(CaKeyType.ECDSA_NISTP256),
				CaKeyType.ECDSA_NISTP256, null);

		assertThatThrownBy(() -> ExternalCaKey.parse(line)).isInstanceOf(ExternalCaKey.InvalidKey.class)
				.hasMessageContaining("without options or a host pattern");
	}

	@Test
	void aPemPublicKeyIsRefusedWithoutBeingQuoted() throws Exception {
		String pem = "-----BEGIN PUBLIC KEY----- " + b64(generate(CaKeyType.ECDSA_NISTP256).getEncoded());

		assertThatThrownBy(() -> ExternalCaKey.parse(pem)).isInstanceOf(ExternalCaKey.InvalidKey.class)
				.hasMessageContaining("not this key type").hasMessageNotContaining("BEGIN");
	}

	@Test
	void aKeyTypeWithNoKeyIsRefused() {
		assertThatThrownBy(() -> ExternalCaKey.parse("ecdsa-sha2-nistp256"))
				.isInstanceOf(ExternalCaKey.InvalidKey.class).hasMessageContaining("no key");
	}

	@ParameterizedTest
	@ValueSource(strings = {"", "   "})
	void nothingIsRefused(String text) {
		assertThatThrownBy(() -> ExternalCaKey.parse(text)).isInstanceOf(ExternalCaKey.InvalidKey.class);
		assertThatThrownBy(() -> ExternalCaKey.parse(null)).isInstanceOf(ExternalCaKey.InvalidKey.class);
	}

	@Test
	void keyTextThatIsNotBase64IsRefusedWithoutEchoingIt() {
		assertThatThrownBy(() -> ExternalCaKey.parse("ecdsa-sha2-nistp256 not*base64 secret-comment"))
				.isInstanceOf(ExternalCaKey.InvalidKey.class).hasMessageContaining("not valid base64")
				.hasMessageNotContaining("not*base64").hasMessageNotContaining("secret-comment");
	}

	@Test
	void aKeyOfAnotherCurveUnderThisTypeNameIsRefused() throws Exception {
		String p384 = SshEcdsaPublicKeys.toAuthorizedKey(generate(CaKeyType.ECDSA_NISTP384), CaKeyType.ECDSA_NISTP384,
				null);
		String p256 = SshEcdsaPublicKeys.toAuthorizedKey(generate(CaKeyType.ECDSA_NISTP256), CaKeyType.ECDSA_NISTP256,
				null);

		assertThatThrownBy(() -> ExternalCaKey.parse("ecdsa-sha2-nistp256 " + p384.split(" ")[1]))
				.isInstanceOf(ExternalCaKey.InvalidKey.class).hasMessageContaining("not a valid ecdsa-sha2-nistp256");
		assertThatThrownBy(() -> ExternalCaKey.parse("ecdsa-sha2-nistp384 " + p256.split(" ")[1]))
				.isInstanceOf(ExternalCaKey.InvalidKey.class).hasMessageContaining("not a valid ecdsa-sha2-nistp384");
	}

	@Test
	void trailingBytesAfterTheKeyAreRefused() throws Exception {
		byte[] blob = SshEcdsaPublicKeys.encode(generate(CaKeyType.ECDSA_NISTP256), CaKeyType.ECDSA_NISTP256);
		byte[] padded = Arrays.copyOf(blob, blob.length + 4);

		assertThatThrownBy(() -> ExternalCaKey.parse("ecdsa-sha2-nistp256 " + b64(padded)))
				.isInstanceOf(ExternalCaKey.InvalidKey.class);
	}

	@Test
	void aPointOffTheCurveIsRefused() throws Exception {
		ECPublicKey publicKey = generate(CaKeyType.ECDSA_NISTP256);
		byte[] x = fixed(publicKey.getW().getAffineX());
		byte[] y = fixed(publicKey.getW().getAffineY().add(BigInteger.ONE));
		byte[] q = new byte[65];
		q[0] = 0x04;
		System.arraycopy(x, 0, q, 1, 32);
		System.arraycopy(y, 0, q, 33, 32);
		byte[] blob = new SshWriter().writeString("ecdsa-sha2-nistp256").writeString("nistp256").writeString(q)
				.toByteArray();

		assertThatThrownBy(() -> ExternalCaKey.parse("ecdsa-sha2-nistp256 " + b64(blob)))
				.isInstanceOf(ExternalCaKey.InvalidKey.class);
	}

	@Test
	void twoLinesAreRefused() throws Exception {
		String line = SshEcdsaPublicKeys.toAuthorizedKey(generate(CaKeyType.ECDSA_NISTP256), CaKeyType.ECDSA_NISTP256,
				null);

		assertThatThrownBy(() -> ExternalCaKey.parse(line + "\n" + line)).isInstanceOf(ExternalCaKey.InvalidKey.class)
				.hasMessageContaining("not several");
	}

	@Test
	void anOversizedPasteIsRefusedBeforeItIsParsed() {
		assertThatThrownBy(
				() -> ExternalCaKey.parse("ecdsa-sha2-nistp256 " + "A".repeat(ExternalCaKey.MAX_LINE_LENGTH)))
				.isInstanceOf(ExternalCaKey.InvalidKey.class).hasMessageContaining("longer than");
	}

	private static byte[] fixed(BigInteger value) {
		byte[] raw = value.toByteArray();
		byte[] out = new byte[32];
		int length = Math.min(raw.length, 32);
		System.arraycopy(raw, raw.length - length, out, 32 - length, length);
		return out;
	}
}
