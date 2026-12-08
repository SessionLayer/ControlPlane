package io.sessionlayer.controlplane.ca.backend.external;

import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import java.security.interfaces.ECPublicKey;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * The public key of an external CA, as an operator pastes it: one OpenSSH
 * public-key line, {@code <key type> <base64> [comment]}, such as step-ca's
 * {@code ssh_user_ca_key.pub} or a Vault SSH engine's {@code public_key}.
 *
 * <p>
 * Only an ECDSA key on P-256, P-384 or P-521 is accepted: those are the CA
 * signatures the user-certificate verifier checks. The base64 must decode to
 * exactly the canonical wire encoding of a point on the named curve, so what is
 * stored, published and matched against a certificate's signature key is one
 * byte string. The comment is dropped; it is the CA's label, not its key.
 */
public record ExternalCaKey(CaKeyType keyType, ECPublicKey publicKey, String line) {

	/**
	 * Far above any ECDSA key line; bounds the work an oversized paste can cause.
	 */
	static final int MAX_LINE_LENGTH = 4096;

	private static final Pattern KEY_TYPE_NAME = Pattern.compile("[a-z0-9@.-]{1,64}");

	/**
	 * The text is not a usable external CA key. The message names what is wrong and
	 * quotes at most the key type, never the key or comment.
	 */
	public static final class InvalidKey extends RuntimeException {
		InvalidKey(String message) {
			super(message);
		}
	}

	public String algorithmId() {
		return keyType.algorithmId();
	}

	public static ExternalCaKey parse(String text) {
		if (text == null || text.isBlank()) {
			throw new InvalidKey("keyReference must be the external CA's public key, one OpenSSH public-key line");
		}
		if (text.length() > MAX_LINE_LENGTH) {
			throw new InvalidKey("keyReference is longer than " + MAX_LINE_LENGTH + " characters; it must be the"
					+ " external CA's public key, one OpenSSH public-key line");
		}
		String trimmed = text.strip();
		if (trimmed.indexOf('\n') >= 0 || trimmed.indexOf('\r') >= 0) {
			throw new InvalidKey("keyReference must be one OpenSSH public-key line, not several");
		}
		String[] parts = trimmed.split("\\s+", 3);
		String typeName = parts[0];
		CaKeyType keyType = keyType(typeName);
		if (parts.length < 2) {
			throw new InvalidKey("keyReference has a key type but no key: expected '" + typeName + " <base64>'");
		}
		byte[] blob;
		try {
			blob = Base64.getDecoder().decode(parts[1]);
		} catch (IllegalArgumentException notBase64) {
			throw new InvalidKey("the key in keyReference is not valid base64");
		}
		ECPublicKey publicKey;
		byte[] canonical;
		try {
			publicKey = SshEcdsaPublicKeys.parse(blob);
			canonical = SshEcdsaPublicKeys.encode(publicKey, keyType);
		} catch (IllegalArgumentException malformed) {
			throw new InvalidKey("keyReference is not a valid " + typeName + " public key");
		}
		// Re-encoding and comparing also refuses a blob of another curve under this
		// type name, and trailing bytes the parser would skip.
		if (!Arrays.equals(canonical, blob)) {
			throw new InvalidKey("keyReference is not a valid " + typeName + " public key");
		}
		return new ExternalCaKey(keyType, publicKey,
				keyType.keyTypeName() + " " + Base64.getEncoder().encodeToString(canonical));
	}

	private static CaKeyType keyType(String typeName) {
		try {
			return CaKeyType.fromKeyTypeName(typeName);
		} catch (IllegalArgumentException unsupported) {
			String shown = KEY_TYPE_NAME.matcher(typeName).matches() ? "'" + typeName + "'" : "this key type";
			throw new InvalidKey("an external CA key must be ECDSA (ecdsa-sha2-nistp256, ecdsa-sha2-nistp384 or"
					+ " ecdsa-sha2-nistp521), not " + shown + ": the Control Plane verifies only ECDSA CA signatures."
					+ " Paste the key line alone, without options or a host pattern");
		}
	}
}
