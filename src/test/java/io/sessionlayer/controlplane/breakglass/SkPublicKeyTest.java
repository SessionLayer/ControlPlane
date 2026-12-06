package io.sessionlayer.controlplane.breakglass;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sessionlayer.controlplane.ca.wire.SshWriter;
import java.util.Base64;
import org.junit.jupiter.api.Test;

/**
 * The fingerprint MUST be byte-identical to {@code ssh-keygen -lf} (which the
 * Gateway sends), i.e. {@code "SHA256:" + base64-nopad(SHA-256(blob))} over the
 * exact wire bytes. The vectors are OpenSSH's own test keys
 * ({@code regress/unittests/sshkey/testdata/*_sk1.pub} and their {@code .fp}
 * files, openssh-portable 10.0p1).
 */
class SkPublicKeyTest {

	private static final String ED25519_SK1 = "AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICFo/k5LU8863u66YC9eUO2170QduohPURkQnbLa/dczAAAABHNzaDo=";
	private static final String ED25519_SK1_FP = "SHA256:6WZVJ44bqhAWLVP4Ns0TDkoSQSsZo/h2K+mEvOaNFbw";
	private static final String ECDSA_SK1 = "AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBGdVPkKOLUMZ7b6rZfS8BOHotic4NX4MmuyEmiuvkaeKlbb1F+5oNezRYHpcF6P104trNVEONCu1XX1CA7px+QUAAAAEc3NoOg==";
	private static final String ECDSA_SK1_FP = "SHA256:Go7HO0CVPYG+BSDSk9ZUJBKGSrtBExp6obTa9iqzIUo";

	@Test
	void parsesOpenSshSkEd25519Key() {
		SkPublicKey.Parsed parsed = SkPublicKey.parse(Base64.getDecoder().decode(ED25519_SK1));

		assertThat(parsed.keyType()).isEqualTo(SkPublicKey.SK_ED25519);
		assertThat(parsed.application()).isEqualTo("ssh:");
		assertThat(parsed.fingerprint()).isEqualTo(ED25519_SK1_FP);
	}

	@Test
	void parsesOpenSshSkEcdsaKey() {
		SkPublicKey.Parsed parsed = SkPublicKey.parse(Base64.getDecoder().decode(ECDSA_SK1));

		assertThat(parsed.keyType()).isEqualTo(SkPublicKey.SK_ECDSA);
		assertThat(parsed.application()).isEqualTo("ssh:");
		assertThat(parsed.fingerprint()).isEqualTo(ECDSA_SK1_FP);
	}

	@Test
	void distinctKeysHaveDistinctFingerprints() {
		assertThat(SkPublicKey.parse(ecdsaBlob("ssh:", (byte) 0x11)).fingerprint())
				.isNotEqualTo(SkPublicKey.parse(ecdsaBlob("ssh:", (byte) 0x22)).fingerprint());
		assertThat(SkPublicKey.parse(ed25519Blob(new byte[32], "ssh:")).fingerprint())
				.isNotEqualTo(SkPublicKey.parse(ed25519Blob(new byte[32], "ssh:other")).fingerprint());
	}

	@Test
	void rejectsKeyTypesThatAreNotSecurityKeys() {
		byte[] plainEcdsa = new SshWriter().writeString("ecdsa-sha2-nistp256").writeString("nistp256")
				.writeString(point((byte) 0x11)).toByteArray();
		byte[] plainEd25519 = new SshWriter().writeString("ssh-ed25519").writeString(new byte[32]).toByteArray();
		byte[] skEcdsaCert = new SshWriter().writeString("sk-ecdsa-sha2-nistp256-cert-v01@openssh.com")
				.writeString("nistp256").writeString(point((byte) 0x11)).writeString("ssh:").toByteArray();
		for (byte[] blob : new byte[][]{plainEcdsa, plainEd25519, skEcdsaCert}) {
			assertThatThrownBy(() -> SkPublicKey.parse(blob)).isInstanceOf(IllegalArgumentException.class);
		}
	}

	@Test
	void rejectsMalformedSkEd25519Keys() {
		for (int length : new int[]{0, 31, 33, 64}) {
			byte[] blob = ed25519Blob(new byte[length], "ssh:");
			assertThatThrownBy(() -> SkPublicKey.parse(blob)).as("key of %d bytes", length)
					.isInstanceOf(IllegalArgumentException.class);
		}
		byte[] noApplication = new SshWriter().writeString(SkPublicKey.SK_ED25519).writeString(new byte[32])
				.toByteArray();
		assertThatThrownBy(() -> SkPublicKey.parse(noApplication)).isInstanceOf(RuntimeException.class);
		byte[] withTrailer = new SshWriter().writeString(SkPublicKey.SK_ED25519).writeString(new byte[32])
				.writeString("ssh:").writeBytes(new byte[]{7}).toByteArray();
		assertThatThrownBy(() -> SkPublicKey.parse(withTrailer)).isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void rejectsMalformedSkEcdsaKeys() {
		byte[] wrongCurve = new SshWriter().writeString(SkPublicKey.SK_ECDSA).writeString("nistp384")
				.writeString(point((byte) 0x11)).writeString("ssh:").toByteArray();
		byte[] compressed = new SshWriter().writeString(SkPublicKey.SK_ECDSA).writeString("nistp256")
				.writeString(new byte[33]).writeString("ssh:").toByteArray();
		byte[] withTrailer = new SshWriter().writeString(SkPublicKey.SK_ECDSA).writeString("nistp256")
				.writeString(point((byte) 0x11)).writeString("ssh:").writeBytes(new byte[]{7, 7}).toByteArray();
		for (byte[] blob : new byte[][]{wrongCurve, compressed, withTrailer, new byte[0]}) {
			assertThatThrownBy(() -> SkPublicKey.parse(blob)).isInstanceOf(IllegalArgumentException.class);
		}
		assertThatThrownBy(() -> SkPublicKey.parse(null)).isInstanceOf(IllegalArgumentException.class);
	}

	@Test
	void theApplicationMustBeUtf8AndStartWithSsh() {
		assertThat(SkPublicKey.parse(ed25519Blob(new byte[32], "ssh:breakglass")).application())
				.isEqualTo("ssh:breakglass");
		assertThat(SkPublicKey.parse(ecdsaBlob("ssh:", (byte) 0x11)).application()).isEqualTo("ssh:");
		for (String application : new String[]{"", "ssh", "SSH:", "web:ssh:", "https://example.com"}) {
			assertThatThrownBy(() -> SkPublicKey.parse(ed25519Blob(new byte[32], application))).as(application)
					.isInstanceOf(IllegalArgumentException.class);
			assertThatThrownBy(() -> SkPublicKey.parse(ecdsaBlob(application, (byte) 0x11))).as(application)
					.isInstanceOf(IllegalArgumentException.class);
		}
		// "ssh:" then bytes that are not UTF-8: a lenient decoder would turn them
		// into U+FFFD and accept the key.
		byte[] notUtf8 = {'s', 's', 'h', ':', (byte) 0xC3, 0x28};
		byte[] blob = new SshWriter().writeString(SkPublicKey.SK_ED25519).writeString(new byte[32])
				.writeString(notUtf8).toByteArray();
		assertThatThrownBy(() -> SkPublicKey.parse(blob)).isInstanceOf(IllegalArgumentException.class)
				.hasMessageContaining("UTF-8");
	}

	private static byte[] ecdsaBlob(String application, byte fill) {
		return new SshWriter().writeString(SkPublicKey.SK_ECDSA).writeString("nistp256").writeString(point(fill))
				.writeString(application).toByteArray();
	}

	private static byte[] ed25519Blob(byte[] key, String application) {
		return new SshWriter().writeString(SkPublicKey.SK_ED25519).writeString(key).writeString(application)
				.toByteArray();
	}

	// A structurally valid uncompressed P-256 point (0x04 || X || Y). The
	// fingerprint is a hash of the wire bytes, so the point need not be on the
	// curve.
	private static byte[] point(byte fill) {
		byte[] q = new byte[65];
		q[0] = 0x04;
		for (int i = 1; i < q.length; i++) {
			q[i] = fill;
		}
		return q;
	}
}
