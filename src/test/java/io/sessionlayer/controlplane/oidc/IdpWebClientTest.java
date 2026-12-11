package io.sessionlayer.controlplane.oidc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.sessionlayer.controlplane.ca.backend.vault.VaultTestTls;
import io.sessionlayer.controlplane.support.StubIdp;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.stream.Stream;
import javax.net.ssl.SSLHandshakeException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.reactive.function.client.WebClient;

/**
 * An identity provider behind a private CA, reached through the client the
 * Control Plane builds for it: {@code sessionlayer.oidc.tls.ca-file} is what
 * makes the IdP's certificate trusted, for discovery, the token endpoint and
 * the JWKS alike, and only for that client.
 */
class IdpWebClientTest {

	private static final String CLIENT_ID = "sessionlayer-cp";
	private static final Duration WAIT = Duration.ofSeconds(30);

	@TempDir
	Path temp;

	private StubIdp idp;

	@AfterEach
	void stop() {
		if (idp != null) {
			idp.close();
		}
	}

	@Test
	void discoveryTheTokenEndpointAndTheJwksAreReachedWithTheBundle() throws Exception {
		VaultTestTls.Identity identity = VaultTestTls.forLoopback();
		idp = new StubIdp(CLIENT_ID, identity.serverContext());
		OidcProperties properties = properties(idp.issuer(), identity.writePem(temp));
		IdpWebClient client = new IdpWebClient(WebClient.builder(), properties);
		OidcMetadataService metadata = new OidcMetadataService(client, properties);

		OidcDiscovery discovery = metadata.discovery().block(WAIT);
		assertThat(discovery.issuer()).isEqualTo(idp.issuer());

		Instant expiry = Instant.now().plusSeconds(300);
		idp.registerCode("code-1", "subject-1", "alice@example.com", List.of(), CLIENT_ID, null, expiry);
		String idToken = new OidcClient(client, properties).exchangeCode(discovery, "code-1", "verifier").block(WAIT);
		Jwt verified = new IdpJwtDecoder(metadata, properties, client).decode(idToken).block(WAIT);
		assertThat(verified.getSubject()).isEqualTo("subject-1");
	}

	@Test
	void withoutTheBundleTheIdentityProviderIsNotTrusted() throws Exception {
		VaultTestTls.Identity identity = VaultTestTls.forLoopback();
		idp = new StubIdp(CLIENT_ID, identity.serverContext());
		OidcProperties properties = properties(idp.issuer(), null);

		assertRefusedOnTls(properties);
	}

	@Test
	void aBundleThatDidNotIssueTheIdentityProvidersCertificateIsNotTrusted() throws Exception {
		VaultTestTls.Identity served = VaultTestTls.forLoopback();
		VaultTestTls.Identity other = VaultTestTls.forLoopback();
		idp = new StubIdp(CLIENT_ID, served.serverContext());
		OidcProperties properties = properties(idp.issuer(), other.writePem(temp));

		assertRefusedOnTls(properties);
	}

	/** The bundle replaces the trust anchors, not the host name check. */
	@Test
	void aTrustedCertificateNamingAnotherHostIsStillRefused() throws Exception {
		VaultTestTls.Identity otherHost = VaultTestTls.forOtherHost();
		idp = new StubIdp(CLIENT_ID, otherHost.serverContext());
		OidcProperties properties = properties(idp.issuer(), otherHost.writePem(temp));

		assertRefusedOnTls(properties);
	}

	/** Only the identity provider's client trusts the bundle. */
	@Test
	void theRestOfTheProcessKeepsTheDefaultTrust() throws Exception {
		VaultTestTls.Identity identity = VaultTestTls.forLoopback();
		idp = new StubIdp(CLIENT_ID, identity.serverContext());
		OidcProperties properties = properties(idp.issuer(), identity.writePem(temp));
		IdpWebClient client = new IdpWebClient(WebClient.builder(), properties);
		assertThat(new OidcMetadataService(client, properties).discovery().block(WAIT)).isNotNull();

		String discovery = idp.issuer() + "/.well-known/openid-configuration";
		assertThatThrownBy(() -> WebClient.create().get().uri(discovery).retrieve().toBodilessEntity().block(WAIT))
				.satisfies(e -> assertThat(causes(e)).anyMatch(SSLHandshakeException.class::isInstance));
	}

	/**
	 * The sign-in page drops a failed read, so the discovery service says it: once
	 * per interval, with the issuer and the exception classes, and no stack trace
	 * that could carry a message.
	 */
	@Test
	void anUnreadableDiscoveryIsLoggedOncePerInterval() throws Exception {
		VaultTestTls.Identity identity = VaultTestTls.forLoopback();
		idp = new StubIdp(CLIENT_ID, identity.serverContext());
		OidcProperties properties = properties(idp.issuer(), null);
		IdpWebClient client = new IdpWebClient(WebClient.builder(), properties);
		OidcMetadataService metadata = new OidcMetadataService(client, properties);
		ListAppender<ILoggingEvent> warnings = new ListAppender<>();
		warnings.start();
		Logger logger = (Logger) LoggerFactory.getLogger(OidcMetadataService.class);
		logger.addAppender(warnings);
		try {
			for (int attempt = 0; attempt < 2; attempt++) {
				assertThatThrownBy(() -> metadata.discovery().block(WAIT)).isInstanceOf(RuntimeException.class);
			}
		} finally {
			logger.detachAppender(warnings);
		}

		assertThat(warnings.list).hasSize(1);
		ILoggingEvent warning = warnings.list.get(0);
		assertThat(warning.getLevel()).isEqualTo(Level.WARN);
		assertThat(warning.getFormattedMessage()).contains(idp.issuer()).contains("SSLHandshakeException");
		assertThat(warning.getThrowableProxy()).as("no stack trace").isNull();
	}

	@Test
	void aBundleWithAnHttpIssuerIsRefused() {
		Path bundle = VaultTestTls.forLoopback().writePem(temp);
		OidcProperties properties = properties("http://127.0.0.1:18190", bundle);

		assertThatThrownBy(() -> new IdpWebClient(WebClient.builder(), properties))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("uses http");
	}

	@Test
	void aBundleWithNoCertificateIsRefused() throws IOException {
		Path empty = Files.writeString(temp.resolve("empty.pem"), "");
		OidcProperties properties = properties("https://idp.example.com", empty);

		assertThatThrownBy(() -> new IdpWebClient(WebClient.builder(), properties))
				.isInstanceOf(IllegalStateException.class).hasMessageContaining("contains no PEM certificate");
	}

	private void assertRefusedOnTls(OidcProperties properties) {
		IdpWebClient client = new IdpWebClient(WebClient.builder(), properties);
		OidcMetadataService metadata = new OidcMetadataService(client, properties);

		assertThatThrownBy(() -> metadata.discovery().block(WAIT))
				.satisfies(e -> assertThat(causes(e)).anyMatch(SSLHandshakeException.class::isInstance));
	}

	/** The exception, its causes, and what was suppressed along the way. */
	private static Stream<Throwable> causes(Throwable failure) {
		return Stream.iterate(failure, Objects::nonNull, Throwable::getCause)
				.flatMap(t -> Stream.concat(Stream.of(t), Arrays.stream(t.getSuppressed())));
	}

	private static OidcProperties properties(String issuer, Path bundle) {
		OidcProperties properties = new OidcProperties();
		properties.setEnabled(true);
		properties.setIssuer(issuer);
		properties.setClientId(CLIENT_ID);
		properties.setRedirectUri("https://cp.example.com/v1/auth/callback");
		properties.getTls().setCaFile(bundle == null ? null : bundle.toString());
		return properties;
	}
}
