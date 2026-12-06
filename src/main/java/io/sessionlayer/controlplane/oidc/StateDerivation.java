package io.sessionlayer.controlplane.oidc;

import io.sessionlayer.controlplane.ca.backend.local.Kek;
import io.sessionlayer.controlplane.ca.backend.local.KekProvider;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.stereotype.Component;

/**
 * Derives the PKCE verifier and the nonce of a sign-in from its {@code state},
 * so neither is ever stored.
 *
 * <p>
 * The derivation key has to be the same on every replica, and the same before
 * and after a restart: a sign-in begun on one replica is completed on whichever
 * replica the IdP's redirect lands on, and that replica re-derives the verifier
 * and the nonce. When {@code sessionlayer.oidc.state-hmac-key} is not set the
 * key is therefore HKDF'd from the KEK - the one secret every replica already
 * shares - exactly as {@code MachineTokenSigner}'s is, never generated per
 * process.
 */
@Component
public class StateDerivation {

	private static final String KEY_INFO = "sessionlayer/oidc-state-derivation/v1";
	static final int MIN_KEY_BYTES = 32;

	private final byte[] key;

	public StateDerivation(OidcProperties properties, KekProvider kekProvider) {
		String configured = properties.getStateHmacKey();
		if (configured != null && !configured.isBlank()) {
			this.key = decodeConfiguredKey(configured);
		} else {
			Kek kek = kekProvider.newKek();
			try {
				this.key = kek.derive(KEY_INFO, 32);
			} finally {
				kek.destroy();
			}
		}
	}

	/**
	 * A configured key must be at least {@value #MIN_KEY_BYTES} bytes. Every
	 * authorization request URL carries a state and the nonce HMAC'd from it, so
	 * one observed URL is enough to brute-force a short key offline, and with it
	 * the PKCE verifier of every later sign-in.
	 */
	static byte[] decodeConfiguredKey(String configured) {
		byte[] decoded;
		try {
			decoded = Base64.getDecoder().decode(configured.trim());
		} catch (IllegalArgumentException notBase64) {
			throw new IllegalStateException("sessionlayer.oidc.state-hmac-key is not base64; leave it unset to"
					+ " derive the key from the KEK, or set " + MIN_KEY_BYTES + " random bytes, base64-encoded");
		}
		if (decoded.length < MIN_KEY_BYTES) {
			throw new IllegalStateException("sessionlayer.oidc.state-hmac-key decodes to " + decoded.length
					+ " bytes; it must be at least " + MIN_KEY_BYTES + " random bytes (head -c 32 /dev/urandom |"
					+ " base64), or unset to derive the key from the KEK");
		}
		return decoded;
	}

	public String verifier(String state) {
		return base64Url(hmac(state + ":pkce"));
	}

	public String nonce(String state) {
		return base64Url(hmac(state + ":nonce"));
	}

	public String challenge(String state) {
		try {
			byte[] digest = MessageDigest.getInstance("SHA-256")
					.digest(verifier(state).getBytes(StandardCharsets.UTF_8));
			return base64Url(digest);
		} catch (Exception e) {
			throw new IllegalStateException("SHA-256 unavailable", e);
		}
	}

	private byte[] hmac(String message) {
		try {
			Mac mac = Mac.getInstance("HmacSHA256");
			mac.init(new SecretKeySpec(key, "HmacSHA256"));
			return mac.doFinal(message.getBytes(StandardCharsets.UTF_8));
		} catch (Exception e) {
			throw new IllegalStateException("HMAC unavailable", e);
		}
	}

	private static String base64Url(byte[] raw) {
		return Base64.getUrlEncoder().withoutPadding().encodeToString(raw);
	}
}
