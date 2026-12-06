package io.sessionlayer.controlplane.oidc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtTimestampValidator;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.jwt.ReactiveJwtDecoder;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

class OidcJwtValidationTest {

	private static final String ISS = "https://idp.example";
	private static final String AUD = "sessionlayer-cp";

	private static KeyPair rsa;
	private static KeyPair otherRsa;
	private static ReactiveJwtDecoder decoder;

	@BeforeAll
	static void keys() throws Exception {
		KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
		gen.initialize(2048);
		rsa = gen.generateKeyPair();
		otherRsa = gen.generateKeyPair();
		decoder = buildDecoder((RSAPublicKey) rsa.getPublic());
	}

	private static ReactiveJwtDecoder buildDecoder(RSAPublicKey publicKey) {
		NimbusReactiveJwtDecoder d = NimbusReactiveJwtDecoder.withPublicKey(publicKey).build();
		OAuth2TokenValidator<Jwt> audience = jwt -> jwt.getAudience() != null && jwt.getAudience().contains(AUD)
				? OAuth2TokenValidatorResult.success()
				: OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token"));
		d.setJwtValidator(new DelegatingOAuth2TokenValidator<>(new JwtTimestampValidator(), new JwtIssuerValidator(ISS),
				audience));
		return d;
	}

	@Test
	void validTokenIsAccepted() throws Exception {
		StepVerifier.create(decoder.decode(idToken(rsa, ISS, AUD, Instant.now().plusSeconds(300), "n-1")))
				.assertNext(jwt -> assertThat(jwt.getSubject()).isEqualTo("sub-1")).verifyComplete();
	}

	@Test
	void algNoneIsRejected() throws Exception {
		PlainJWT plain = new PlainJWT(claims(ISS, AUD, Instant.now().plusSeconds(300), "n-1").build());
		StepVerifier.create(decoder.decode(plain.serialize())).verifyError();
	}

	@Test
	void wrongKeySignatureIsRejected() throws Exception {
		StepVerifier.create(decoder.decode(idToken(otherRsa, ISS, AUD, Instant.now().plusSeconds(300), "n-1")))
				.verifyError();
	}

	@Test
	void badIssuerIsRejected() throws Exception {
		StepVerifier
				.create(decoder
						.decode(idToken(rsa, "https://evil.example", AUD, Instant.now().plusSeconds(300), "n-1")))
				.verifyError();
	}

	@Test
	void badAudienceIsRejected() throws Exception {
		StepVerifier
				.create(decoder.decode(idToken(rsa, ISS, "some-other-client", Instant.now().plusSeconds(300), "n-1")))
				.verifyError();
	}

	@Test
	void expiredTokenIsRejected() throws Exception {
		StepVerifier.create(decoder.decode(idToken(rsa, ISS, AUD, Instant.now().minusSeconds(120), "n-1")))
				.verifyError();
	}

	@Test
	void validatorRejectsBadNonceAndResolvesGroups() {
		IdpJwtDecoder mockDecoder = mock(IdpJwtDecoder.class);
		OidcProperties props = new OidcProperties();
		props.setGroupsClaim("groups");
		props.setIdentityClaim("email");
		Jwt jwt = Jwt.withTokenValue("t").header("alg", "RS256").claim("sub", "sub-1")
				.claim("email", "alice@example.com").claim("email_verified", true)
				.claim("groups", List.of("admins", "sre")).claim("nonce", "n-1").issuedAt(Instant.now())
				.expiresAt(Instant.now().plusSeconds(300)).build();
		when(mockDecoder.decode("t")).thenReturn(Mono.just(jwt));
		IdTokenValidator validator = new IdTokenValidator(mockDecoder, props);

		StepVerifier.create(validator.validate("t", "n-1")).assertNext(resolved -> {
			assertThat(resolved.identity()).isEqualTo("alice@example.com");
			assertThat(resolved.groups()).containsExactlyInAnyOrder("admins", "sre");
		}).verifyComplete();

		StepVerifier.create(validator.validate("t", "wrong-nonce")).verifyError();
	}

	@Test
	void aMissingIdentityClaimFailsInsteadOfFallingBackToSub() {
		Jwt subOnly = token(Map.of());

		assertThatThrownBy(() -> validator(new OidcProperties()).resolve(subOnly))
				.isInstanceOfSatisfying(IdTokenValidator.InvalidIdToken.class,
						invalid -> assertThat(invalid.reason())
								.isEqualTo(IdTokenValidator.InvalidIdToken.IDENTITY_CLAIM_MISSING))
				.hasMessageContaining("'email'").hasMessageContaining("never falls back to 'sub'");
	}

	@Test
	void aBlankIdentityClaimIsMissing() {
		assertThatThrownBy(() -> validator(new OidcProperties()).resolve(token(Map.of("email", " "))))
				.isInstanceOfSatisfying(IdTokenValidator.InvalidIdToken.class, invalid -> assertThat(invalid.reason())
						.isEqualTo(IdTokenValidator.InvalidIdToken.IDENTITY_CLAIM_MISSING));
	}

	@Test
	void aMissingNonEmailIdentityClaimAlsoFails() {
		OidcProperties props = new OidcProperties();
		props.setIdentityClaim("preferred_username");

		assertThatThrownBy(() -> validator(props).resolve(token(Map.of("email", "alice@example.com"))))
				.isInstanceOfSatisfying(IdTokenValidator.InvalidIdToken.class, invalid -> assertThat(invalid.reason())
						.isEqualTo(IdTokenValidator.InvalidIdToken.IDENTITY_CLAIM_MISSING));
	}

	@Test
	void aVerifiedEmailResolves() {
		assertThat(validator(new OidcProperties())
				.resolve(token(Map.of("email", "alice@example.com", "email_verified", true))).identity())
				.isEqualTo("alice@example.com");
	}

	/** OIDC Core §5.1 says boolean; some IdPs send the string. */
	@Test
	void aVerifiedEmailAssertedAsTheStringTrueResolves() {
		assertThat(validator(new OidcProperties())
				.resolve(token(Map.of("email", "alice@example.com", "email_verified", "TRUE"))).identity())
				.isEqualTo("alice@example.com");
	}

	@Test
	void anEmailWithoutEmailVerifiedIsRefusedByDefault() {
		assertThatThrownBy(() -> validator(new OidcProperties()).resolve(token(Map.of("email", "alice@example.com"))))
				.isInstanceOfSatisfying(IdTokenValidator.InvalidIdToken.class,
						invalid -> assertThat(invalid.reason())
								.isEqualTo(IdTokenValidator.InvalidIdToken.EMAIL_NOT_VERIFIED))
				.hasMessageContaining("sessionlayer.oidc.require-email-verified");
	}

	@ParameterizedTest
	@ValueSource(booleans = {true, false})
	void anEmailTheIdpCallsUnverifiedIsRefusedEvenWithTheOptOut(boolean requireEmailVerified) {
		OidcProperties props = new OidcProperties();
		props.setRequireEmailVerified(requireEmailVerified);

		for (Object unverified : List.of(false, "false", "yes", 1)) {
			assertThatThrownBy(() -> validator(props)
					.resolve(token(Map.of("email", "alice@example.com", "email_verified", unverified))))
					.isInstanceOfSatisfying(IdTokenValidator.InvalidIdToken.class,
							invalid -> assertThat(invalid.reason())
									.isEqualTo(IdTokenValidator.InvalidIdToken.EMAIL_NOT_VERIFIED));
		}
	}

	/** The opt-out is for IdPs that never send the claim, such as Entra ID. */
	@Test
	void theOptOutAcceptsAnEmailWhoseVerificationIsNotAsserted() {
		OidcProperties props = new OidcProperties();
		props.setRequireEmailVerified(false);

		assertThat(validator(props).resolve(token(Map.of("email", "alice@example.com"))).identity())
				.isEqualTo("alice@example.com");
	}

	@Test
	void emailVerifiedIsOnlyConsultedWhenTheIdentityClaimIsEmail() {
		OidcProperties props = new OidcProperties();
		props.setIdentityClaim("preferred_username");

		assertThat(validator(props)
				.resolve(token(
						Map.of("preferred_username", "alice", "email", "alice@example.com", "email_verified", false)))
				.identity()).isEqualTo("alice");
	}

	/**
	 * KELVIN SIGN lower-cases to ASCII k: folded, it would sign in as
	 * kate@corp.example. It is refused instead, as is an address in the
	 * service-account namespace.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"\u212Aate@corp.example", "\uFF4Bate@corp.example", "kate@corp.example.",
			"sa:kate@corp.example"})
	void aVerifiedEmailThatCouldPassForAnotherIsRefusedNotFolded(String email) {
		assertThatThrownBy(
				() -> validator(new OidcProperties()).resolve(token(Map.of("email", email, "email_verified", true))))
				.isInstanceOfSatisfying(IdTokenValidator.InvalidIdToken.class, invalid -> assertThat(invalid.reason())
						.isEqualTo(IdTokenValidator.InvalidIdToken.IDENTITY_NOT_ACCEPTED));
	}

	@Test
	void aVerifiedEmailIsFolded() {
		assertThat(validator(new OidcProperties())
				.resolve(token(Map.of("email", "Kate@Corp.Example", "email_verified", true))).identity())
				.isEqualTo("kate@corp.example");
	}

	/** No claim, opaque or not, may name a service-account principal. */
	@Test
	void anOpaqueIdentityInTheServiceAccountNamespaceIsRefused() {
		OidcProperties props = new OidcProperties();
		props.setIdentityClaim("preferred_username");

		assertThatThrownBy(() -> validator(props).resolve(token(Map.of("preferred_username", "SA:deploy-bot"))))
				.isInstanceOfSatisfying(IdTokenValidator.InvalidIdToken.class, invalid -> assertThat(invalid.reason())
						.isEqualTo(IdTokenValidator.InvalidIdToken.IDENTITY_NOT_ACCEPTED));
		assertThat(validator(props).resolve(token(Map.of("preferred_username", "Kerberos@REALM"))).identity())
				.isEqualTo("Kerberos@REALM");
	}

	@Test
	void validateRefusesAnUnverifiedEmailAfterTheNonceCheck() {
		IdpJwtDecoder mockDecoder = mock(IdpJwtDecoder.class);
		when(mockDecoder.decode("t"))
				.thenReturn(Mono.just(token(Map.of("email", "alice@example.com", "nonce", "n-1"))));

		StepVerifier.create(new IdTokenValidator(mockDecoder, new OidcProperties()).validate("t", "n-1"))
				.expectErrorSatisfies(
						e -> assertThat(e)
								.isInstanceOfSatisfying(IdTokenValidator.InvalidIdToken.class,
										invalid -> assertThat(invalid.reason())
												.isEqualTo(IdTokenValidator.InvalidIdToken.EMAIL_NOT_VERIFIED)))
				.verify();
	}

	private static IdTokenValidator validator(OidcProperties props) {
		return new IdTokenValidator(mock(IdpJwtDecoder.class), props);
	}

	private static Jwt token(Map<String, Object> claims) {
		Jwt.Builder b = Jwt.withTokenValue("t").header("alg", "RS256").claim("sub", "sub-only").issuedAt(Instant.now())
				.expiresAt(Instant.now().plusSeconds(300));
		claims.forEach(b::claim);
		return b.build();
	}

	private static String idToken(KeyPair key, String iss, String aud, Instant exp, String nonce) throws Exception {
		SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claims(iss, aud, exp, nonce).build());
		jwt.sign(new RSASSASigner(key.getPrivate()));
		return jwt.serialize();
	}

	private static JWTClaimsSet.Builder claims(String iss, String aud, Instant exp, String nonce) {
		return new JWTClaimsSet.Builder().issuer(iss).audience(aud).subject("sub-1").claim("email", "alice@example.com")
				.claim("nonce", nonce).issueTime(Date.from(Instant.now().minusSeconds(5)))
				.expirationTime(Date.from(exp)).claim("extra", Map.of());
	}
}
