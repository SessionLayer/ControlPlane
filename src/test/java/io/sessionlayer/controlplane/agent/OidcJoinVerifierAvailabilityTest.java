package io.sessionlayer.controlplane.agent;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import io.sessionlayer.controlplane.agent.AgentJoinException.Reason;
import io.sessionlayer.controlplane.support.StubIdp;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.web.reactive.function.client.WebClient;

/**
 * An OIDC join the Control Plane could not check is not a refused one: a
 * workload issuer whose JWKS cannot be fetched (refused, or never answering)
 * makes the join {@code UNAVAILABLE}, which the Agent retries. A token the
 * issuer's published keys do not verify stays {@code UNAUTHENTICATED}, so a
 * forged signature can never be made to look retryable.
 */
class OidcJoinVerifierAvailabilityTest {

	private static final String AUDIENCE = "sessionlayer-agents";
	private static final String NODE = "node-avail-1";
	private static final String ISSUER = "https://workload-idp.example";
	private static final Duration WAIT = Duration.ofSeconds(30);

	private static KeyPair attacker;

	private StubIdp idp;
	private ServerSocket silent;

	@BeforeAll
	static void keys() throws Exception {
		KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
		generator.initialize(2048);
		attacker = generator.generateKeyPair();
	}

	@AfterEach
	void stop() throws IOException {
		if (idp != null) {
			idp.close();
		}
		if (silent != null) {
			silent.close();
		}
	}

	@Test
	void anIssuerThatRefusesTheConnectionIsUnavailable() throws Exception {
		int port;
		try (ServerSocket closed = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
			port = closed.getLocalPort();
		}
		OidcJoinVerifier verifier = verifier("http://127.0.0.1:" + port + "/jwks", ISSUER, WAIT);

		assertThat(refusal(verifier, sign("k1", ISSUER)).reason()).isEqualTo(Reason.UNAVAILABLE);
	}

	/** Connections queue in the backlog, and no request is ever answered. */
	@Test
	void anIssuerThatNeverAnswersIsUnavailable() throws Exception {
		silent = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
		String jwksUri = "http://127.0.0.1:" + silent.getLocalPort() + "/jwks";
		OidcJoinVerifier verifier = verifier(jwksUri, ISSUER, Duration.ofMillis(500));

		assertThat(refusal(verifier, sign("k1", ISSUER)).reason()).isEqualTo(Reason.UNAVAILABLE);
	}

	/** The control: this issuer and verifier accept a genuine token. */
	@Test
	void aGenuineTokenFromAReachableIssuerIsAccepted() throws Exception {
		idp = new StubIdp("unused");
		OidcJoinVerifier verifier = verifier(idp.issuer() + "/jwks", idp.issuer(), WAIT);

		String token = idp.workloadToken(AUDIENCE, "node_name", NODE, Instant.now().plusSeconds(300));
		verifier.verify(token, NODE).block(WAIT);
		assertThat(idp.jwksRequests()).isPositive();
	}

	/** Signed by another key under the issuer's own key id. */
	@Test
	void aForgedSignatureFromAReachableIssuerStaysUnauthenticated() throws Exception {
		idp = new StubIdp("unused");
		OidcJoinVerifier verifier = verifier(idp.issuer() + "/jwks", idp.issuer(), WAIT);

		assertThat(refusal(verifier, sign("stub-1", idp.issuer())).reason()).isEqualTo(Reason.UNAUTHENTICATED);
		assertThat(idp.jwksRequests()).isPositive();
	}

	/**
	 * A key id the issuer does not publish: the JWKS is fetched again and still has
	 * no such key.
	 */
	@Test
	void aKeyTheIssuerDoesNotPublishStaysUnauthenticated() throws Exception {
		idp = new StubIdp("unused");
		OidcJoinVerifier verifier = verifier(idp.issuer() + "/jwks", idp.issuer(), WAIT);

		assertThat(refusal(verifier, sign("not-published", idp.issuer())).reason()).isEqualTo(Reason.UNAUTHENTICATED);
		assertThat(idp.jwksRequests()).isPositive();
	}

	private static AgentJoinException refusal(OidcJoinVerifier verifier, String token) {
		Throwable error = catchThrowable(() -> verifier.verify(token, NODE).block(WAIT));
		assertThat(error).isInstanceOf(AgentJoinException.class);
		return (AgentJoinException) error;
	}

	/** A well-formed token for this node, signed with the attacker's key. */
	private static String sign(String keyId, String issuer) throws Exception {
		JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(issuer).subject("workload-sa").audience(AUDIENCE)
				.claim("node_name", NODE).issueTime(Date.from(Instant.now().minusSeconds(5)))
				.expirationTime(Date.from(Instant.now().plusSeconds(300))).build();
		SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(keyId).build(), claims);
		jwt.sign(new RSASSASigner(attacker.getPrivate()));
		return jwt.serialize();
	}

	private static OidcJoinVerifier verifier(String jwksUri, String issuer, Duration decodeTimeout) {
		AgentJoinProperties properties = new AgentJoinProperties();
		AgentJoinProperties.Oidc oidc = properties.getOidc();
		oidc.setEnabled(true);
		oidc.setIssuer(issuer);
		oidc.setJwksUri(jwksUri);
		oidc.setAudience(AUDIENCE);
		oidc.setNodeClaim("node_name");
		return new OidcJoinVerifier(properties, WebClient.builder(), decodeTimeout);
	}
}
