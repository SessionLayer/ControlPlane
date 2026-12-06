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

	private final byte[] key;

	public StateDerivation(OidcProperties properties, KekProvider kekProvider) {
		String configured = properties.getStateHmacKey();
		if (configured != null && !configured.isBlank()) {
			this.key = Base64.getDecoder().decode(configured.trim());
		} else {
			Kek kek = kekProvider.newKek();
			try {
				this.key = kek.derive(KEY_INFO, 32);
			} finally {
				kek.destroy();
			}
		}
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
