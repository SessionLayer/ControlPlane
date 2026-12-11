package io.sessionlayer.controlplane.oidc;

import io.netty.handler.ssl.SslContext;
import io.netty.handler.ssl.SslContextBuilder;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManagerFactory;
import org.springframework.http.client.reactive.ReactorClientHttpConnector;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.netty.http.client.HttpClient;

/**
 * The one {@link WebClient} every call to the identity provider goes through:
 * OIDC discovery, the JWKS and the token endpoint. With
 * {@code sessionlayer.oidc.tls.ca-file} set it trusts the certificates in that
 * bundle alone, so the bundle must cover every host the discovery document
 * names, and nothing else in the process trusts them. Unset, it keeps the JVM's
 * default trust.
 */
@Component
public class IdpWebClient {

	private final WebClient webClient;

	public IdpWebClient(WebClient.Builder builder, OidcProperties properties) {
		this.webClient = build(builder, OidcTlsTrust.forProperties(properties));
	}

	public WebClient webClient() {
		return webClient;
	}

	/**
	 * A {@link WebClient} from {@code builder} that trusts the certificates of
	 * {@code trust} alone, or the builder's own client when {@code trust} is
	 * {@code null}. For any OIDC client given its own CA bundle
	 * ({@link OidcTlsTrust#forBundle}).
	 */
	public static WebClient build(WebClient.Builder builder, TrustManagerFactory trust) {
		if (trust != null) {
			SslContext tls = sslContext(trust);
			// Reactor Netty still verifies the host name against a custom SslContext.
			HttpClient http = HttpClient.create().secure(spec -> spec.sslContext(tls));
			builder.clientConnector(new ReactorClientHttpConnector(http));
		}
		return builder.build();
	}

	private static SslContext sslContext(TrustManagerFactory trust) {
		try {
			return SslContextBuilder.forClient().trustManager(trust).build();
		} catch (SSLException e) {
			throw new IllegalStateException("could not build a TLS context from the CA bundle", e);
		}
	}
}
