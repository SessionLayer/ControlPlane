package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.sessionlayer.controlplane.data.config.ServiceAccount;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.machine.MachineIdentityService;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.AbstractConfigApiIT;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPrivateKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.reactive.server.WebTestClient;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.web.reactive.function.BodyInserters;

/**
 * The token endpoint as an OAuth client sees it: RFC 6749 §2.3, §3.2, §4.4,
 * §5.1 and §5.2, RFC 7521/7523 as updated by RFC 10070, and RFC 8414 metadata.
 */
class OAuthTokenEndpointIT extends AbstractConfigApiIT {

	private static final String TOKEN = "/v1/oauth2/token";
	private static final String ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

	@Autowired
	private MachineIdentityService machineIdentity;
	@Autowired
	private ServiceAccountRepository serviceAccounts;

	@Test
	void clientSecretPostIssuesANonCacheableBearerToken() {
		Client c = secretClient();

		WebTestClient.ResponseSpec response = post(
				form("grant_type", "client_credentials", "client_id", c.name, "client_secret", c.secret), null);
		response.expectStatus().isOk().expectHeader().valueEquals(HttpHeaders.CACHE_CONTROL, "no-store").expectHeader()
				.valueEquals(HttpHeaders.PRAGMA, "no-cache").expectBody().jsonPath("$.token_type").isEqualTo("Bearer")
				.jsonPath("$.expires_in").isNumber().jsonPath("$.access_token").isNotEmpty().jsonPath("$.scope")
				.doesNotExist();
	}

	// RFC 6749 §2.3.1: id and secret are form-urlencoded inside Basic.
	@Test
	void clientSecretBasicIsSupported() {
		Client c = secretClient();
		String token = accessToken(post(form("grant_type", "client_credentials"), basic(c.name, c.secret)));

		client.get().uri("/v1/service-accounts").header("Authorization", "Bearer " + token).exchange().expectStatus()
				.isForbidden();
	}

	// RFC 6749 §3.2: unknown parameters are ignored, so clients that send
	// resource/audience still interoperate. §3.1: an empty value is omitted.
	@Test
	void unknownAndEmptyParametersAreIgnored() {
		Client c = secretClient();
		post(form("grant_type", "client_credentials", "resource", "https://cp.it.example", "audience", "x", "scope",
				""), basic(c.name, c.secret)).expectStatus().isOk();
	}

	@Test
	void aJsonBodyIsAMalformedRequest() {
		Client c = secretClient();
		client.post().uri(TOKEN).contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("grant_type", "client_credentials", "client_id", c.name, "client_secret", c.secret))
				.exchange().expectStatus().isBadRequest().expectHeader()
				.valueEquals(HttpHeaders.CACHE_CONTROL, "no-store").expectBody().jsonPath("$.error")
				.isEqualTo("invalid_request");
	}

	@Test
	void aRepeatedParameterIsAMalformedRequest() {
		Client c = secretClient();
		MultiValueMap<String, String> body = form("grant_type", "client_credentials");
		body.add("grant_type", "client_credentials");
		post(body, basic(c.name, c.secret)).expectStatus().isBadRequest().expectBody().jsonPath("$.error")
				.isEqualTo("invalid_request");
	}

	// RFC 6749 §2.3 / §5.2: one client-authentication method per request.
	@Test
	void basicTogetherWithABodySecretIsAMalformedRequest() {
		Client c = secretClient();
		post(form("grant_type", "client_credentials", "client_secret", c.secret), basic(c.name, c.secret))
				.expectStatus().isBadRequest().expectBody().jsonPath("$.error").isEqualTo("invalid_request");
	}

	@Test
	void failedClientAuthenticationIsA401WithABasicChallenge() {
		Client c = secretClient();
		expectInvalidClient(post(form("grant_type", "client_credentials"), basic(c.name, "wrong-secret")));
		expectInvalidClient(post(form("grant_type", "client_credentials"), null));
		expectInvalidClient(post(form("grant_type", "client_credentials"), "Bearer not-a-client-credential"));
		expectInvalidClient(
				post(form("grant_type", "client_credentials", "client_id", "someone-else"), basic(c.name, c.secret)));
	}

	@Test
	void grantTypeAndScopeErrorsUseTheirOAuthCodes() {
		Client c = secretClient();
		post(form("grant_type", "password"), basic(c.name, c.secret)).expectStatus().isBadRequest().expectBody()
				.jsonPath("$.error").isEqualTo("unsupported_grant_type");
		post(form("grant_type", "client_credentials", "scope", "admin"), basic(c.name, c.secret)).expectStatus()
				.isBadRequest().expectBody().jsonPath("$.error").isEqualTo("invalid_scope");
	}

	@Test
	void privateKeyJwtWithTheIssuerAsSoleAudienceIsAccepted() throws Exception {
		ServiceAccount sa = account("svc-ep-key-");
		KeyPair key = p256();
		machineIdentity.issueCredential(sa.id(), "private_key_jwt", pem(key), null, false, "admin").block();

		post(form("grant_type", "client_credentials", "client_assertion_type", ASSERTION_TYPE, "client_assertion",
				assertion(key, sa.name(), List.of(ISSUER))), null).expectStatus().isOk();

		expectInvalidClient(post(form("grant_type", "client_credentials", "client_assertion_type", ASSERTION_TYPE,
				"client_assertion", assertion(key, sa.name(), List.of(ISSUER + TOKEN))), null));

		// RFC 7521 §4.2.1: an assertion beside Basic is more than one mechanism.
		expectInvalidClient(post(form("grant_type", "client_credentials", "client_assertion_type", ASSERTION_TYPE,
				"client_assertion", assertion(key, sa.name(), List.of(ISSUER))), basic(sa.name(), "x")));
	}

	@Test
	void metadataDescribesTheEndpointForOAuthClients() {
		client.get().uri("/.well-known/oauth-authorization-server").exchange().expectStatus().isOk().expectBody()
				.jsonPath("$.issuer").isEqualTo(ISSUER).jsonPath("$.token_endpoint").isEqualTo(ISSUER + TOKEN)
				.jsonPath("$.grant_types_supported").isEqualTo(List.of("client_credentials"))
				.jsonPath("$.token_endpoint_auth_methods_supported")
				.isEqualTo(List.of("private_key_jwt", "client_secret_basic", "client_secret_post"))
				.jsonPath("$.token_endpoint_auth_signing_alg_values_supported")
				.value(algs -> assertThat(String.valueOf(algs)).contains("ES256").doesNotContain("none")
						.doesNotContain("HS"))
				// RFC 8414 §3.2: arrays with zero elements are omitted.
				.jsonPath("$.response_types_supported").doesNotExist();
	}

	// W-37: the credential list shows expiry and the rotation signal, never a
	// secret.
	@Test
	void credentialsAreListedWithTheirExpiryAndNeverTheirSecret() {
		ServiceAccount sa = account("svc-ep-list-");
		var soon = machineIdentity.issueCredential(sa.id(), "client_secret", null, 86_400L, false, "admin").block();
		machineIdentity.issueCredential(sa.id(), "client_secret", null, null, false, "admin").block();
		String admin = tokenWith("svc-ep-admin-" + UUID.randomUUID(), PlatformPermissions.USER_MANAGE);

		client.get().uri("/v1/service-accounts/" + sa.id() + "/credentials").header("Authorization", "Bearer " + admin)
				.exchange().expectStatus().isOk().expectBody().jsonPath("$.credentials.length()").isEqualTo(2)
				.jsonPath("$.credentials[0].id").isEqualTo(soon.credential().id().toString())
				.jsonPath("$.credentials[0].expiringSoon").isEqualTo(true).jsonPath("$.credentials[1].expiringSoon")
				.isEqualTo(false).jsonPath("$.credentials[0].notAfter").isNotEmpty()
				.jsonPath("$.credentials[0].clientSecret").doesNotExist().jsonPath("$.credentials[1].clientSecret")
				.doesNotExist();

		client.get().uri("/v1/service-accounts/" + UUID.randomUUID() + "/credentials")
				.header("Authorization", "Bearer " + admin).exchange().expectStatus().isNotFound();
		String none = tokenWith("svc-ep-none-" + UUID.randomUUID());
		client.get().uri("/v1/service-accounts/" + sa.id() + "/credentials").header("Authorization", "Bearer " + none)
				.exchange().expectStatus().isForbidden();
	}

	@Test
	void credentialTtlRulesAreValidationErrors() throws Exception {
		ServiceAccount sa = account("svc-ep-ttl-");
		String admin = tokenWith("svc-ep-ttladmin-" + UUID.randomUUID(), PlatformPermissions.USER_MANAGE);
		for (Map<String, Object> body : List.<Map<String, Object>>of(
				Map.of("credentialType", "client_secret", "nonExpiring", true),
				Map.of("credentialType", "client_secret", "ttlSeconds", 31_536_001L), Map.of("credentialType",
						"private_key_jwt", "publicKeyPem", pem(p256()), "ttlSeconds", 60, "nonExpiring", true))) {
			client.post().uri("/v1/service-accounts/" + sa.id() + "/credentials")
					.header("Authorization", "Bearer " + admin).contentType(MediaType.APPLICATION_JSON).bodyValue(body)
					.exchange().expectStatus().isEqualTo(422);
		}
		client.post().uri("/v1/service-accounts/" + sa.id() + "/credentials").header("Authorization", "Bearer " + admin)
				.contentType(MediaType.APPLICATION_JSON).bodyValue(Map.of("credentialType", "client_secret")).exchange()
				.expectStatus().isCreated().expectBody().jsonPath("$.notAfter").isNotEmpty().jsonPath("$.expiringSoon")
				.isEqualTo(false).jsonPath("$.clientSecret").isNotEmpty();
	}

	/**
	 * A private_key_jwt credential is a public key. A request that names only a
	 * JWKS URI is refused and stores nothing (the Control Plane never fetched a
	 * JWKS, so such a credential could never authenticate); a key issued through
	 * the API authenticates at the token endpoint.
	 */
	@Test
	void aPrivateKeyJwtCredentialIsAPublicKeyIssuedThroughTheApi() throws Exception {
		ServiceAccount sa = account("svc-ep-pem-");
		String admin = tokenWith("svc-ep-pemadmin-" + UUID.randomUUID(), PlatformPermissions.USER_MANAGE);
		String credentials = "/v1/service-accounts/" + sa.id() + "/credentials";

		client.post().uri(credentials).header("Authorization", "Bearer " + admin)
				.contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("credentialType", "private_key_jwt", "jwksUri", "https://keys.example/jwks"))
				.exchange().expectStatus().isBadRequest();
		client.get().uri(credentials).header("Authorization", "Bearer " + admin).exchange().expectStatus().isOk()
				.expectBody().jsonPath("$.credentials").isEmpty();

		KeyPair key = p256();
		client.post().uri(credentials).header("Authorization", "Bearer " + admin)
				.contentType(MediaType.APPLICATION_JSON)
				.bodyValue(Map.of("credentialType", "private_key_jwt", "publicKeyPem", pem(key))).exchange()
				.expectStatus().isCreated().expectBody().jsonPath("$.fingerprint").isNotEmpty();

		post(form("grant_type", "client_credentials", "client_assertion_type", ASSERTION_TYPE, "client_assertion",
				assertion(key, sa.name(), List.of(ISSUER))), null).expectStatus().isOk().expectBody()
				.jsonPath("$.access_token").isNotEmpty();
	}

	private static void expectInvalidClient(WebTestClient.ResponseSpec response) {
		response.expectStatus().isUnauthorized().expectHeader()
				.valueEquals(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"sessionlayer\"").expectHeader()
				.valueEquals(HttpHeaders.CACHE_CONTROL, "no-store").expectBody().jsonPath("$.error")
				.isEqualTo("invalid_client").jsonPath("$.error_description").doesNotExist();
	}

	private WebTestClient.ResponseSpec post(MultiValueMap<String, String> form, String authorization) {
		WebTestClient.RequestBodySpec request = client.post().uri(TOKEN)
				.contentType(MediaType.APPLICATION_FORM_URLENCODED);
		if (authorization != null) {
			request = request.header(HttpHeaders.AUTHORIZATION, authorization);
		}
		return request.body(BodyInserters.fromFormData(form)).exchange();
	}

	private static String accessToken(WebTestClient.ResponseSpec response) {
		Object token = response.expectStatus().isOk().returnResult(Map.class).getResponseBody().blockFirst()
				.get("access_token");
		return token.toString();
	}

	private static MultiValueMap<String, String> form(String... pairs) {
		MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
		for (int i = 0; i < pairs.length; i += 2) {
			form.add(pairs[i], pairs[i + 1]);
		}
		return form;
	}

	private static String basic(String id, String secret) {
		String joined = URLEncoder.encode(id, StandardCharsets.UTF_8) + ":"
				+ URLEncoder.encode(secret, StandardCharsets.UTF_8);
		return "Basic " + Base64.getEncoder().encodeToString(joined.getBytes(StandardCharsets.UTF_8));
	}

	private record Client(String name, String secret) {
	}

	private Client secretClient() {
		ServiceAccount sa = account("svc-ep-");
		var issued = machineIdentity.issueCredential(sa.id(), "client_secret", null, null, false, "admin").block();
		return new Client(sa.name(), issued.clientSecret());
	}

	private ServiceAccount account(String prefix) {
		return serviceAccounts
				.save(ServiceAccount.create(prefix + UUID.randomUUID(), "test", "client_secret", null, "api")).block();
	}

	private static KeyPair p256() throws Exception {
		KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
		gen.initialize(new ECGenParameterSpec("secp256r1"));
		return gen.generateKeyPair();
	}

	private static String pem(KeyPair key) {
		return "-----BEGIN PUBLIC KEY-----\n"
				+ Base64.getMimeEncoder(64, "\n".getBytes()).encodeToString(key.getPublic().getEncoded())
				+ "\n-----END PUBLIC KEY-----\n";
	}

	private static String assertion(KeyPair key, String subject, List<String> audience) throws Exception {
		JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(subject).subject(subject).audience(audience)
				.jwtID("jti-" + UUID.randomUUID()).expirationTime(Date.from(Instant.now().plusSeconds(120))).build();
		SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256)
				.type(new com.nimbusds.jose.JOSEObjectType("client-authentication+jwt")).build(), claims);
		jwt.sign(new ECDSASigner((ECPrivateKey) key.getPrivate()));
		return jwt.serialize();
	}
}
