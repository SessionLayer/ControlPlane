package io.sessionlayer.controlplane.oidc;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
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

	private static final Logger LOG = LoggerFactory.getLogger(OidcMetadataService.class);

	/**
	 * The sign-in page asks for the document on every load, so a failure that lasts
	 * warns once per interval, not once per page.
	 */
	static final Duration WARN_INTERVAL = Duration.ofMinutes(1);

	private final WebClient http;
	private final OidcProperties properties;
	private final AtomicReference<Cached> cache = new AtomicReference<>();
	private final AtomicLong lastWarnedAtMillis = new AtomicLong();

	private record Cached(OidcDiscovery discovery, long fetchedAtMillis) {
	}

	public OidcMetadataService(IdpWebClient idp, OidcProperties properties) {
		this.http = idp.webClient();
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
		}).doOnError(this::warnUnreadable);
	}

	/**
	 * Each caller handles a failed read its own way, and the sign-in page drops it,
	 * so this is where it gets said: the issuer and the exception classes, never a
	 * message, response or credential. A TLS refusal shows as an
	 * {@code SSLHandshakeException} in the chain.
	 */
	private void warnUnreadable(Throwable error) {
		long now = System.currentTimeMillis();
		long last = lastWarnedAtMillis.get();
		if (now - last < WARN_INTERVAL.toMillis() || !lastWarnedAtMillis.compareAndSet(last, now)) {
			return;
		}
		LOG.warn("OIDC discovery failed for issuer {}: {}; sign-in fails until it succeeds", properties.getIssuer(),
				causeChain(error));
	}

	private static String causeChain(Throwable error) {
		StringBuilder chain = new StringBuilder(error.getClass().getSimpleName());
		Throwable cause = error.getCause();
		for (int depth = 0; cause != null && depth < 8; depth++, cause = cause.getCause()) {
			chain.append(" <- ").append(cause.getClass().getSimpleName());
		}
		return chain.toString();
	}

	private static String text(JsonNode node, String field) {
		JsonNode v = node.get(field);
		return v == null || v.isNull() ? null : v.asString();
	}
}
