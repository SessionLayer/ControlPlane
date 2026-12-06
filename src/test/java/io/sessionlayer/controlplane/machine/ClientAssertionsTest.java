package io.sessionlayer.controlplane.machine;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import org.junit.jupiter.api.Test;

class ClientAssertionsTest {

	@Test
	void parsesClaimsAndVerifiesWithMatchingKey() throws Exception {
		KeyPair key = rsa();
		String assertion = assertion(key, "svc-1", "jti-1", Instant.now().plusSeconds(60));

		ClientAssertions.Claims claims = ClientAssertions.parseUnverified(assertion);
		assertThat(claims.subject()).isEqualTo("svc-1");
		assertThat(claims.jti()).isEqualTo("jti-1");
		assertThat(claims.audience()).contains("sessionlayer://cp");

		assertThat(ClientAssertions.verify(assertion, key.getPublic())).isTrue();
	}

	@Test
	void rejectsSignatureFromAnotherKey() throws Exception {
		String assertion = assertion(rsa(), "svc-1", "jti-1", Instant.now().plusSeconds(60));
		assertThat(ClientAssertions.verify(assertion, rsa().getPublic())).isFalse();
	}

	// RFC 10070: clients SHOULD type the assertion and servers SHOULD NOT require
	// it; any other explicit type is a different token and is refused.
	@Test
	void acceptsTypedAndUntypedAssertionsButNotOtherTypes() throws Exception {
		KeyPair key = rsa();
		assertThat(ClientAssertions.parseUnverified(typed(key, null))).isNotNull();
		assertThat(ClientAssertions.parseUnverified(typed(key, "client-authentication+jwt"))).isNotNull();
		assertThat(ClientAssertions.parseUnverified(typed(key, "JWT"))).isNotNull();
		assertThat(ClientAssertions.parseUnverified(typed(key, "at+jwt"))).isNull();
	}

	// An HMAC "assertion" keyed with something public must never verify; neither
	// must an algorithm that does not match the registered key's curve.
	@Test
	void refusesSymmetricAndMismatchedAlgorithms() throws Exception {
		JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer("svc").subject("svc").jwtID("j")
				.expirationTime(Date.from(Instant.now().plusSeconds(60))).build();
		SignedJWT hmac = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
		hmac.sign(new com.nimbusds.jose.crypto.MACSigner(new byte[32]));
		assertThat(ClientAssertions.parseUnverified(hmac.serialize())).isNull();
		assertThat(ClientAssertions.verify(hmac.serialize(), rsa().getPublic())).isFalse();

		KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
		ec.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
		KeyPair p256 = ec.generateKeyPair();
		SignedJWT es256 = new SignedJWT(new JWSHeader(JWSAlgorithm.ES256), claims);
		es256.sign(new com.nimbusds.jose.crypto.ECDSASigner((java.security.interfaces.ECPrivateKey) p256.getPrivate()));
		assertThat(ClientAssertions.verify(es256.serialize(), p256.getPublic())).isTrue();
		assertThat(ClientAssertions.verify(es256.serialize(), rsa().getPublic())).isFalse();
	}

	@Test
	void parseOfGarbageIsNull() {
		assertThat(ClientAssertions.parseUnverified("not-a-jwt")).isNull();
	}

	private static KeyPair rsa() throws Exception {
		KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
		gen.initialize(2048);
		return gen.generateKeyPair();
	}

	private static String typed(KeyPair key, String type) throws Exception {
		JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer("svc").subject("svc").jwtID("j")
				.expirationTime(Date.from(Instant.now().plusSeconds(60))).build();
		JWSHeader.Builder header = new JWSHeader.Builder(JWSAlgorithm.RS256);
		if (type != null) {
			header.type(new com.nimbusds.jose.JOSEObjectType(type));
		}
		SignedJWT jwt = new SignedJWT(header.build(), claims);
		jwt.sign(new RSASSASigner(key.getPrivate()));
		return jwt.serialize();
	}

	private static String assertion(KeyPair key, String subject, String jti, Instant exp) throws Exception {
		JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(subject).subject(subject)
				.audience(List.of("sessionlayer://cp")).jwtID(jti).expirationTime(Date.from(exp)).build();
		SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claims);
		jwt.sign(new RSASSASigner(key.getPrivate()));
		return jwt.serialize();
	}
}
