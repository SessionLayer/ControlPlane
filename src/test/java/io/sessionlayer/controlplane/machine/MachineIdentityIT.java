package io.sessionlayer.controlplane.machine;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.sessionlayer.controlplane.data.config.ServiceAccount;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import io.sessionlayer.controlplane.data.runtime.ServiceAccountCredential;
import io.sessionlayer.controlplane.data.runtime.ServiceAccountCredentialRepository;
import io.sessionlayer.controlplane.machine.MachineIdentityService.TokenRequest;
import io.sessionlayer.controlplane.machine.MachineIdentityService.TokenRequestDenied;
import io.sessionlayer.controlplane.support.AbstractAuthIT;
import io.sessionlayer.controlplane.web.ApiProblemException;
import io.sessionlayer.controlplane.web.ApiProblemType;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import reactor.test.StepVerifier;

class MachineIdentityIT extends AbstractAuthIT {

	private static final String ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

	@Autowired
	MachineIdentityService machineIdentity;
	@Autowired
	ServiceAccountRepository serviceAccounts;
	@Autowired
	ServiceAccountCredentialRepository credentials;
	@Autowired
	AuditEventRepository auditEvents;
	@Autowired
	MachineTokenSigner signer;

	@Test
	void privateKeyJwtIssuesATokenAndBlocksReplay() throws Exception {
		ServiceAccount sa = seedAccount("svc-pkjwt-" + UUID.randomUUID());
		KeyPair clientKey = rsa();
		issueKey(sa, clientKey);

		String assertion = clientAssertion(clientKey, sa.name(), List.of(ISSUER));
		var token = machineIdentity.issueToken(assertionRequest(null, assertion), "203.0.113.10").block();
		assertThat(token).isNotNull();
		assertThat(subjectOf(token.accessToken())).isEqualTo(sa.name());

		expectDenied(assertionRequest(null, assertion), "invalid_client");
	}

	// RFC 7523 as updated by RFC 10070: the issuer identifier and nothing else.
	@Test
	void assertionAudienceMustBeTheIssuerAsItsSoleValue() throws Exception {
		ServiceAccount sa = seedAccount("svc-aud-" + UUID.randomUUID());
		KeyPair clientKey = rsa();
		issueKey(sa, clientKey);

		for (List<String> audience : List.of(List.of(ISSUER, "https://elsewhere.example"),
				List.of(ISSUER + "/v1/oauth2/token"), List.of("sessionlayer://cp"), List.<String>of())) {
			expectDenied(assertionRequest(null, clientAssertion(clientKey, sa.name(), audience)), "invalid_client");
		}
		var token = machineIdentity.issueToken(
				assertionRequest(null, clientAssertion(clientKey, sa.name(), List.of(ISSUER))), "203.0.113.9").block();
		assertThat(token).isNotNull();
	}

	// RFC 7521 §4.2: client_id, when present, must name the asserted client.
	@Test
	void aClientIdNamingAnotherClientIsRefused() throws Exception {
		ServiceAccount sa = seedAccount("svc-cid-" + UUID.randomUUID());
		KeyPair clientKey = rsa();
		issueKey(sa, clientKey);

		expectDenied(assertionRequest("someone-else", clientAssertion(clientKey, sa.name(), List.of(ISSUER))),
				"invalid_client");
		var token = machineIdentity
				.issueToken(assertionRequest(sa.name(), clientAssertion(clientKey, sa.name(), List.of(ISSUER))),
						"203.0.113.9")
				.block();
		assertThat(token).isNotNull();
	}

	@Test
	void anAssertionBesideASecretIsInvalidClient() throws Exception {
		ServiceAccount sa = seedAccount("svc-mix-" + UUID.randomUUID());
		KeyPair clientKey = rsa();
		issueKey(sa, clientKey);
		var secret = machineIdentity.issueCredential(sa.id(), "client_secret", null, null, null, false, "admin")
				.block();

		expectDenied(
				new TokenRequest("client_credentials", sa.name(), ASSERTION_TYPE,
						clientAssertion(clientKey, sa.name(), List.of(ISSUER)), secret.clientSecret(), null),
				"invalid_client");
	}

	@Test
	void grantTypeAndScopeAreChecked() {
		expectDenied(new TokenRequest(null, "x", null, null, "y", null), "invalid_request");
		expectDenied(new TokenRequest("password", "x", null, null, "y", null), "unsupported_grant_type");
		expectDenied(new TokenRequest("client_credentials", "x", null, null, "y", "admin"), "invalid_scope");
		expectDenied(new TokenRequest("client_credentials", null, null, null, null, null), "invalid_client");
	}

	@Test
	void clientSecretIssuesATokenAndRevocationIsImmediate() {
		ServiceAccount sa = seedAccount("svc-secret-" + UUID.randomUUID());
		var issued = machineIdentity.issueCredential(sa.id(), "client_secret", null, null, null, false, "admin")
				.block();
		assertThat(issued.clientSecret()).isNotBlank();

		var token = machineIdentity
				.issueToken(new TokenRequest("client_credentials", sa.name(), null, null, issued.clientSecret(), null),
						"203.0.113.12")
				.block();
		assertThat(token).isNotNull();

		machineIdentity.revokeCredential(sa.id(), issued.credential().id(), "admin").block();

		expectDenied(new TokenRequest("client_credentials", sa.name(), null, null, issued.clientSecret(), null),
				"invalid_client");
	}

	// The denied event is never attributed to the client_id the caller typed.
	@Test
	void aDeniedRequestIsAuditedWithoutTakingTheClaimedClientAsActor() {
		String claimed = "victim-" + UUID.randomUUID();
		expectDenied(new TokenRequest("client_credentials", claimed, null, null, "wrong", null), "invalid_client");

		assertThat(auditEvents.findByActor(claimed).collectList().block()).isEmpty();
		assertThat(auditEvents.findByActor("unauthenticated").collectList().block()).anySatisfy(
				event -> assertThat(event.detail().path("claimed_client_id").asString("")).isEqualTo(claimed));
	}

	// FR-AUTH-12 / SCOPE §D: credentials expire by default.
	@Test
	void credentialsExpireByDefault() {
		ServiceAccount sa = seedAccount("svc-ttl-" + UUID.randomUUID());
		Instant before = Instant.now();

		var secret = machineIdentity.issueCredential(sa.id(), "client_secret", null, null, null, false, "admin").block()
				.credential();
		assertThat(secret.notAfter()).isBetween(before.plus(Duration.ofDays(90)),
				Instant.now().plus(Duration.ofDays(90)));

		var key = machineIdentity.issueCredential(sa.id(), "private_key_jwt", null, jwks(), null, false, "admin")
				.block().credential();
		assertThat(key.notAfter()).isBetween(before.plus(Duration.ofDays(365)),
				Instant.now().plus(Duration.ofDays(365)));

		var shortLived = machineIdentity.issueCredential(sa.id(), "client_secret", null, null, 3600L, false, "admin")
				.block().credential();
		assertThat(shortLived.notAfter()).isBefore(Instant.now().plus(Duration.ofHours(2)));
	}

	@Test
	void onlyAKeyCredentialCanBeNonExpiringAndOnlyExplicitly() {
		ServiceAccount sa = seedAccount("svc-forever-" + UUID.randomUUID());

		var forever = machineIdentity.issueCredential(sa.id(), "private_key_jwt", null, jwks(), null, true, "admin")
				.block().credential();
		assertThat(forever.notAfter()).isNull();
		assertThat(auditEvents.findByActor("admin").collectList().block()).anySatisfy(event -> {
			assertThat(event.action()).isEqualTo("machine.credential.issue");
			assertThat(event.detail().get("credential_id").stringValue()).isEqualTo(forever.id().toString());
			assertThat(event.detail().get("non_expiring").stringValue()).isEqualTo("true");
		});

		expectValidation(machineIdentity.issueCredential(sa.id(), "client_secret", null, null, null, true, "admin"));
		expectValidation(machineIdentity.issueCredential(sa.id(), "private_key_jwt", null, jwks(), 60L, true, "admin"));
		expectValidation(
				machineIdentity.issueCredential(sa.id(), "client_secret", null, null, 31_536_001L, false, "admin"));
		expectValidation(machineIdentity.issueCredential(sa.id(), "client_secret", null, null, 0L, false, "admin"));
	}

	@Test
	void theExpirySignalCountsActiveCredentialsInsideTheWarningWindow() {
		ServiceAccount sa = seedAccount("svc-soon-" + UUID.randomUUID());
		Instant now = Instant.now();
		long before = machineIdentity.countExpiringSoon(now).block();

		ServiceAccountCredential soon = machineIdentity
				.issueCredential(sa.id(), "client_secret", null, null, Duration.ofDays(3).toSeconds(), false, "admin")
				.block().credential();
		ServiceAccountCredential later = machineIdentity
				.issueCredential(sa.id(), "client_secret", null, null, Duration.ofDays(30).toSeconds(), false, "admin")
				.block().credential();

		assertThat(MachineIdentityService.expiringSoon(soon, Instant.now())).isTrue();
		assertThat(MachineIdentityService.expiringSoon(later, Instant.now())).isFalse();
		assertThat(machineIdentity.countExpiringSoon(Instant.now()).block()).isEqualTo(before + 1);

		machineIdentity.revokeCredential(sa.id(), soon.id(), "admin").block();
		assertThat(machineIdentity.countExpiringSoon(Instant.now()).block()).isEqualTo(before);
		assertThat(MachineIdentityService.expiringSoon(credentials.findById(soon.id()).block(), Instant.now()))
				.isFalse();
	}

	private void expectDenied(TokenRequest request, String error) {
		StepVerifier.create(machineIdentity.issueToken(request, "203.0.113.20"))
				.verifyErrorSatisfies(e -> assertThat(e).isInstanceOf(TokenRequestDenied.class)
						.extracting(d -> ((TokenRequestDenied) d).error()).isEqualTo(error));
	}

	private static void expectValidation(reactor.core.publisher.Mono<?> issuance) {
		StepVerifier.create(issuance).verifyErrorSatisfies(e -> assertThat(e).isInstanceOf(ApiProblemException.class)
				.extracting(p -> ((ApiProblemException) p).type()).isEqualTo(ApiProblemType.VALIDATION));
	}

	private void issueKey(ServiceAccount sa, KeyPair clientKey) {
		machineIdentity.issueCredential(sa.id(), "private_key_jwt", pem(clientKey), null, null, false, "admin").block();
	}

	private static TokenRequest assertionRequest(String clientId, String assertion) {
		return new TokenRequest("client_credentials", clientId, ASSERTION_TYPE, assertion, null, null);
	}

	private ServiceAccount seedAccount(String name) {
		return serviceAccounts.save(ServiceAccount.create(name, "test", "private_key_jwt", null, "api")).block();
	}

	private String subjectOf(String token) throws Exception {
		SignedJWT jwt = SignedJWT.parse(token);
		assertThat(jwt.verify(new MACVerifier(signer.verificationKey()))).isTrue();
		return jwt.getJWTClaimsSet().getSubject();
	}

	private static String clientAssertion(KeyPair key, String subject, List<String> audience) throws Exception {
		JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(subject).subject(subject).audience(audience)
				.jwtID("jti-" + UUID.randomUUID()).expirationTime(Date.from(Instant.now().plusSeconds(120))).build();
		SignedJWT jwt = new SignedJWT(new JWSHeader(JWSAlgorithm.RS256), claims);
		jwt.sign(new RSASSASigner(key.getPrivate()));
		return jwt.serialize();
	}

	private static KeyPair rsa() throws Exception {
		KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
		gen.initialize(2048);
		return gen.generateKeyPair();
	}

	private static String pem(KeyPair key) {
		return "-----BEGIN PUBLIC KEY-----\n"
				+ Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(key.getPublic().getEncoded())
				+ "\n-----END PUBLIC KEY-----\n";
	}

	private static String jwks() {
		return "https://keys.example/" + UUID.randomUUID() + "/jwks";
	}
}
