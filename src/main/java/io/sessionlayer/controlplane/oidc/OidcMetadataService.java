package io.sessionlayer.controlplane.oidc;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;
import tools.jackson.databind.JsonNode;

/**
 * Lazy-loaded, with the issuer-mismatch defence. (`alg:none` is rejected in
 * {@code IdpJwtDecoder}, not here.)
 */
@Service
public class OidcMetadataService {

	private final WebClient http;
	private final OidcProperties properties;
	private final AtomicReference<Cached> cache = new AtomicReference<>();

	private record Cached(OidcDiscovery discovery, long fetchedAtMillis) {
	}

	public OidcMetadataService(WebClient.Builder httpBuilder, OidcProperties properties) {
		this.http = httpBuilder.build();
		this.properties = properties;
	}

	public Mono<OidcDiscovery> discovery() {
		Cached cached = cache.get();
		if (cached != null && !stale(cached)) {
			return Mono.just(cached.discovery());
		}
		return Mono.defer(this::fetch).doOnNext(d -> cache.set(new Cached(d, System.currentTimeMillis())))
				.onErrorResume(err -> cached != null ? Mono.just(cached.discovery()) : Mono.error(err));
	}

	private boolean stale(Cached cached) {
		return System.currentTimeMillis() - cached.fetchedAtMillis() > properties.getJwksCacheTtl().toMillis();
	}

	private Mono<OidcDiscovery> fetch() {
		if (properties.getIssuer() == null || properties.getIssuer().isBlank()) {
			return Mono.error(new IllegalStateException("OIDC discovery needs sessionlayer.oidc.issuer"));
		}
		String url = properties.getIssuer().replaceAll("/+$", "") + "/.well-known/openid-configuration";
		return http.get().uri(url).retrieve().bodyToMono(JsonNode.class).timeout(Duration.ofSeconds(10)).map(node -> {
			String discoveredIssuer = text(node, "issuer");
			if (discoveredIssuer == null || !discoveredIssuer.equals(properties.getIssuer())) {
				throw new IllegalStateException("OIDC discovery issuer mismatch: expected " + properties.getIssuer()
						+ " got " + discoveredIssuer);
			}
			return new OidcDiscovery(discoveredIssuer, text(node, "authorization_endpoint"),
					text(node, "token_endpoint"), text(node, "jwks_uri"), text(node, "device_authorization_endpoint"),
					text(node, "end_session_endpoint"));
		});
	}

	private static String text(JsonNode node, String field) {
		JsonNode v = node.get(field);
		return v == null || v.isNull() ? null : v.asString();
	}
}
