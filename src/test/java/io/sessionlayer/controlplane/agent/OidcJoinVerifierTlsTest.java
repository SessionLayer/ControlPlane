package io.sessionlayer.controlplane.agent;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

import io.sessionlayer.controlplane.ca.backend.vault.VaultTestTls;
import io.sessionlayer.controlplane.support.StubIdp;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.stream.Stream;
import javax.net.ssl.SSLHandshakeException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.web.reactive.function.client.WebClient;

/**
 * A workload issuer whose JWKS endpoint is served with a private CA's
 * certificate, as a self-managed Kubernetes API server serves it with the
 * cluster CA: {@code sessionlayer.agent-join.oidc.tls.ca-file} is what makes
 * the JWKS reachable, and only for the join verifier's client.
 */
class OidcJoinVerifierTlsTest {

	private static final String AUDIENCE = "sessionlayer-agents";
	private static final String NODE = "node-tls-1";
	private static final Duration WAIT = Duration.ofSeconds(30);

	@TempDir
	Path temp;

	private StubIdp issuer;

	@AfterEach
	void stop() {
		if (issuer != null) {
			issuer.close();
		}
	}

	@Test
	void aWorkloadTokenIsVerifiedAgainstAJwksTrustedThroughTheBundle() throws Exception {
		VaultTestTls.Identity identity = VaultTestTls.forLoopback();
		issuer = new StubIdp("unused", identity.serverContext());
		OidcJoinVerifier verifier = verifier(issuer.issuer() + "/jwks", identity.writePem(temp));

		verifier.verify(token(), NODE).block(WAIT);
		assertThat(issuer.jwksRequests()).isEqualTo(1);
	}

	@Test
	void withoutTheBundleTheJwksIsNotTrusted() throws Exception {
		VaultTestTls.Identity identity = VaultTestTls.forLoopback();
		issuer = new StubIdp("unused", identity.serverContext());

		assertRefusedAtTheHandshake(verifier(issuer.issuer() + "/jwks", null));
	}

	@Test
	void aBundleThatDidNotIssueTheJwksCertificateIsNotTrusted() throws Exception {
		VaultTestTls.Identity served = VaultTestTls.forLoopback();
		VaultTestTls.Identity other = VaultTestTls.forLoopback();
		issuer = new StubIdp("unused", served.serverContext());

		assertRefusedAtTheHandshake(verifier(issuer.issuer() + "/jwks", other.writePem(temp)));
	}

	/** The bundle replaces the trust anchors, not the host name check. */
	@Test
	void aTrustedCertificateNamingAnotherHostIsStillRefused() throws Exception {
		VaultTestTls.Identity otherHost = VaultTestTls.forOtherHost();
		issuer = new StubIdp("unused", otherHost.serverContext());

		assertRefusedAtTheHandshake(verifier(issuer.issuer() + "/jwks", otherHost.writePem(temp)));
	}

	@Test
	void aBundleWithAnHttpJwksUriIsRefused() {
		Path bundle = VaultTestTls.forLoopback().writePem(temp);

		assertThatThrownBy(() -> verifier("http://127.0.0.1:18190/jwks", bundle))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("uses http");
	}

	@Test
	void aBundleWithNoCertificateIsRefused() throws IOException {
		Path empty = Files.writeString(temp.resolve("empty.pem"), "");

		assertThatThrownBy(() -> verifier("https://kubernetes.default.svc/openid/v1/jwks", empty))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("contains no PEM certificate");
	}

	/**
	 * Refused at the TLS handshake: no request reached the JWKS endpoint. A JWKS
	 * the verifier cannot fetch makes the issuer unavailable, which the Agent
	 * retries, not a refused token.
	 */
	private void assertRefusedAtTheHandshake(OidcJoinVerifier verifier) {
		Throwable refused = catchThrowable(() -> verifier.verify(token(), NODE).block(WAIT));

		assertThat(refused).isInstanceOf(AgentJoinException.class);
		assertThat(((AgentJoinException) refused).reason()).isEqualTo(AgentJoinException.Reason.UNAVAILABLE);
		assertThat(causes(refused)).anyMatch(SSLHandshakeException.class::isInstance);
		assertThat(issuer.jwksRequests()).isZero();
	}

	/** The exception, its causes, and what was suppressed along the way. */
	private static Stream<Throwable> causes(Throwable failure) {
		return Stream.iterate(failure, Objects::nonNull, Throwable::getCause)
				.flatMap(t -> Stream.concat(Stream.of(t), Arrays.stream(t.getSuppressed())));
	}

	private String token() {
		return issuer.workloadToken(AUDIENCE, "node_name", NODE, Instant.now().plusSeconds(300));
	}

	private OidcJoinVerifier verifier(String jwksUri, Path bundle) {
		AgentJoinProperties properties = new AgentJoinProperties();
		AgentJoinProperties.Oidc oidc = properties.getOidc();
		oidc.setEnabled(true);
		oidc.setIssuer(issuer == null ? "https://kubernetes.default.svc" : issuer.issuer());
		oidc.setJwksUri(jwksUri);
		oidc.setAudience(AUDIENCE);
		oidc.setNodeClaim("node_name");
		oidc.getTls().setCaFile(bundle == null ? null : bundle.toString());
		return new OidcJoinVerifier(properties, WebClient.builder());
	}
}
