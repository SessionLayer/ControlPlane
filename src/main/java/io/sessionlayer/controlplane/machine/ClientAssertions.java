package io.sessionlayer.controlplane.machine;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jwt.SignedJWT;
import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.List;
import java.util.Set;

final class ClientAssertions {

	/**
	 * The JWS algorithms a private_key_jwt assertion may use, as published in the
	 * RFC 8414 metadata. Asymmetric only: an HMAC or {@code none} assertion is
	 * refused before any key is tried.
	 */
	static final List<String> SIGNING_ALGORITHMS = List.of("ES256", "ES384", "ES512", "PS256", "PS384", "PS512",
			"RS256", "RS384", "RS512");

	/**
	 * RFC 10070 asks clients to type the assertion and servers not to require it,
	 * so an untyped or generic {@code JWT} assertion is accepted. Any other
	 * explicit type is a different kind of token and is refused.
	 */
	private static final Set<String> ACCEPTED_TYPES = Set.of("client-authentication+jwt", "jwt");

	private ClientAssertions() {
	}

	record Claims(String issuer, String subject, String jti, Instant expiresAt, List<String> audience) {
	}

	static Claims parseUnverified(String assertion) {
		try {
			SignedJWT jwt = SignedJWT.parse(assertion);
			if (!SIGNING_ALGORITHMS.contains(jwt.getHeader().getAlgorithm().getName())
					|| !acceptedType(jwt.getHeader().getType())) {
				return null;
			}
			var set = jwt.getJWTClaimsSet();
			Instant exp = set.getExpirationTime() == null ? null : set.getExpirationTime().toInstant();
			return new Claims(set.getIssuer(), set.getSubject(), set.getJWTID(), exp,
					set.getAudience() == null ? List.of() : set.getAudience());
		} catch (Exception malformed) {
			return null;
		}
	}

	static boolean verify(String assertion, PublicKey key) {
		try {
			SignedJWT jwt = SignedJWT.parse(assertion);
			JWSAlgorithm algorithm = jwt.getHeader().getAlgorithm();
			if (!SIGNING_ALGORITHMS.contains(algorithm.getName())) {
				return false;
			}
			JWSVerifier verifier = switch (key) {
				case RSAPublicKey rsa -> new RSASSAVerifier(rsa);
				case ECPublicKey ec -> new ECDSAVerifier(ec);
				default -> null;
			};
			return verifier != null && verifier.supportedJWSAlgorithms().contains(algorithm) && jwt.verify(verifier);
		} catch (Exception invalid) {
			return false;
		}
	}

	private static boolean acceptedType(JOSEObjectType type) {
		return type == null || ACCEPTED_TYPES.contains(type.getType().toLowerCase(java.util.Locale.ROOT));
	}
}
