package io.sessionlayer.controlplane.breakglass;

import io.sessionlayer.controlplane.ca.wire.SshReader;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;

/**
 * An OpenSSH FIDO2 security-key public key as a break-glass credential holds
 * it: {@code sk-ecdsa-sha2-nistp256@openssh.com} or
 * {@code sk-ssh-ed25519@openssh.com}, in the wire format of OpenSSH
 * PROTOCOL.u2f, whose FIDO application is UTF-8 and starts with {@code ssh:}
 * (OpenSSH refuses any other at key generation). Only the structure is checked
 * here. The Gateway verifies the
 * possession signature against the key, and its user-presence and
 * user-verification flags, before it asks the Control Plane to resolve it.
 */
public final class SkPublicKey {

	public static final String SK_ECDSA = "sk-ecdsa-sha2-nistp256@openssh.com";
	public static final String SK_ED25519 = "sk-ssh-ed25519@openssh.com";

	private static final String CURVE = "nistp256";
	private static final int P256_COORD_BYTES = 32;
	private static final int ED25519_KEY_BYTES = 32;
	private static final String APPLICATION_PREFIX = "ssh:";

	private SkPublicKey() {
	}

	public record Parsed(String keyType, String fingerprint, String application) {
	}

	public static Parsed parse(byte[] blob) {
		if (blob == null || blob.length == 0) {
			throw new IllegalArgumentException("empty security-key blob");
		}
		SshReader reader = new SshReader(blob);
		String keyType = reader.readStringUtf8();
		switch (keyType) {
			case SK_ECDSA -> {
				String curve = reader.readStringUtf8();
				if (!CURVE.equals(curve)) {
					throw new IllegalArgumentException("curve does not match " + SK_ECDSA);
				}
				byte[] q = reader.readString();
				if (q.length != 1 + 2 * P256_COORD_BYTES || q[0] != 0x04) {
					throw new IllegalArgumentException("expected uncompressed EC point (0x04||X||Y)");
				}
			}
			case SK_ED25519 -> {
				if (reader.readString().length != ED25519_KEY_BYTES) {
					throw new IllegalArgumentException("expected a 32-byte Ed25519 public key");
				}
			}
			default -> throw new IllegalArgumentException("not a security-key public key type");
		}
		String application = application(reader.readString());
		if (reader.hasRemaining()) {
			throw new IllegalArgumentException("trailing bytes after the security-key application");
		}
		return new Parsed(keyType, fingerprint(blob), application);
	}

	private static String application(byte[] bytes) {
		String application;
		try {
			application = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes)).toString();
		} catch (CharacterCodingException notUtf8) {
			throw new IllegalArgumentException("the security-key application is not UTF-8");
		}
		if (!application.startsWith(APPLICATION_PREFIX)) {
			throw new IllegalArgumentException("the security-key application must start with " + APPLICATION_PREFIX);
		}
		return application;
	}

	public static String fingerprint(byte[] blob) {
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256").digest(blob);
			return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(digest);
		} catch (Exception e) {
			throw new IllegalStateException("SHA-256 unavailable", e);
		}
	}
}
