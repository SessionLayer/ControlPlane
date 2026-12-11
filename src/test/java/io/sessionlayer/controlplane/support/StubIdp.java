package io.sessionlayer.controlplane.support;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPublicKey;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;

public final class StubIdp implements AutoCloseable {

	private final HttpServer server;
	private final String issuer;
	private final KeyPair keyPair;
	private final RSAKey jwk;
	private final Map<String, JWTClaimsSet> codes = new ConcurrentHashMap<>();
	private final Map<String, String> challenges = new ConcurrentHashMap<>();
	private final AtomicInteger jwksRequests = new AtomicInteger();

	public StubIdp(String clientId) throws Exception {
		this(clientId, null);
	}

	/**
	 * The same IdP over HTTPS, presenting the identity {@code tls} holds, as an IdP
	 * behind a private CA does; {@code null} serves plain HTTP.
	 */
	public StubIdp(String clientId, SSLContext tls) throws Exception {
		KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
		gen.initialize(2048);
		this.keyPair = gen.generateKeyPair();
		this.jwk = new RSAKey.Builder((RSAPublicKey) keyPair.getPublic()).keyID("stub-1").build();
		InetSocketAddress loopback = new InetSocketAddress("127.0.0.1", 0);
		this.server = tls == null ? HttpServer.create(loopback, 0) : https(loopback, tls);
		this.issuer = (tls == null ? "http" : "https") + "://127.0.0.1:" + server.getAddress().getPort();

		server.createContext("/.well-known/openid-configuration",
				ex -> json(ex,
						"{" + "\"issuer\":\"" + issuer + "\"," + "\"authorization_endpoint\":\"" + issuer
								+ "/authorize\"," + "\"token_endpoint\":\"" + issuer + "/token\"," + "\"jwks_uri\":\""
								+ issuer + "/jwks\"}"));
		server.createContext("/jwks", ex -> {
			jwksRequests.incrementAndGet();
			json(ex, "{\"keys\":[" + jwk.toPublicJWK().toJSONString() + "]}");
		});
		server.createContext("/token", ex -> {
			String body = new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
			String code = param(body, "code");
			JWTClaimsSet claims = code == null ? null : codes.remove(code);
			String challenge = code == null ? null : challenges.remove(code);
			if (claims == null || challenge != null && !challenge.equals(s256(param(body, "code_verifier")))) {
				json(ex, 400, "{\"error\":\"invalid_grant\"}");
				return;
			}
			try {
				json(ex, "{\"access_token\":\"opaque\",\"token_type\":\"Bearer\",\"id_token\":\"" + sign(claims)
						+ "\"}");
			} catch (Exception signingFailed) {
				json(ex, 500, "{\"error\":\"server_error\"}");
			}
		});
		server.start();
	}

	private static HttpsServer https(InetSocketAddress address, SSLContext tls) throws IOException {
		HttpsServer server = HttpsServer.create(address, 0);
		server.setHttpsConfigurator(new HttpsConfigurator(tls));
		return server;
	}

	public String issuer() {
		return issuer;
	}

	/** How many requests reached the JWKS endpoint: none when TLS refused them. */
	public int jwksRequests() {
		return jwksRequests.get();
	}

	/**
	 * An ID token for a verified email address, as a well-configured IdP issues.
	 */
	public void registerCode(String code, String subject, String email, List<String> groups, String aud, String nonce,
			Instant expiry) {
		registerCode(code, subject, email, groups, aud, nonce, Instant.now().minusSeconds(5), expiry);
	}

	/**
	 * As above, with the token's {@code iat} and a groups claim of any JSON shape
	 * ({@code null} leaves the claim out).
	 */
	public void registerCode(String code, String subject, String email, Object groups, String aud, String nonce,
			Instant issuedAt, Instant expiry) {
		Map<String, Object> claims = new java.util.LinkedHashMap<>();
		if (email != null) {
			claims.put("email", email);
			claims.put("email_verified", true);
		}
		if (groups != null) {
			claims.put("groups", groups);
		}
		register(code, subject, claims, aud, nonce, issuedAt, expiry);
	}

	/** An ID token carrying exactly {@code claims} beside the registered ones. */
	public void registerCode(String code, String subject, Map<String, Object> claims, String aud, String nonce,
			Instant expiry) {
		register(code, subject, claims, aud, nonce, Instant.now().minusSeconds(5), expiry);
	}

	private void register(String code, String subject, Map<String, Object> claims, String aud, String nonce,
			Instant issuedAt, Instant expiry) {
		JWTClaimsSet.Builder b = new JWTClaimsSet.Builder().issuer(issuer).subject(subject).audience(aud)
				.issueTime(Date.from(issuedAt)).expirationTime(Date.from(expiry));
		claims.forEach(b::claim);
		if (nonce != null) {
			b.claim("nonce", nonce);
		}
		codes.put(code, b.build());
	}

	/**
	 * Makes the token endpoint enforce PKCE (RFC 7636 §4.6) for {@code code}: the
	 * exchange must present the verifier this {@code S256} challenge was made from.
	 */
	public void requirePkce(String code, String codeChallenge) {
		challenges.put(code, codeChallenge);
	}

	private static String s256(String verifier) {
		if (verifier == null) {
			return null;
		}
		try {
			return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(java.security.MessageDigest
					.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII)));
		} catch (java.security.NoSuchAlgorithmException e) {
			throw new IllegalStateException(e);
		}
	}

	/**
	 * A signed token from this issuer with exactly {@code claims} beside the
	 * registered ones.
	 */
	public String token(String subject, Map<String, Object> claims, String aud, Instant expiry) {
		JWTClaimsSet.Builder b = new JWTClaimsSet.Builder().issuer(issuer).subject(subject).audience(aud)
				.issueTime(Date.from(Instant.now().minusSeconds(5))).expirationTime(Date.from(expiry));
		claims.forEach(b::claim);
		try {
			return sign(b.build());
		} catch (Exception signingFailed) {
			throw new IllegalStateException("failed to sign token", signingFailed);
		}
	}

	/** A signed ID token as a client would present it as a REST bearer. */
	public String idToken(String subject, String email, Object groups, String aud, Instant issuedAt, Instant expiry) {
		JWTClaimsSet.Builder b = new JWTClaimsSet.Builder().issuer(issuer).subject(subject).audience(aud)
				.issueTime(Date.from(issuedAt)).expirationTime(Date.from(expiry)).claim("email", email)
				.claim("email_verified", true);
		if (groups != null) {
			b.claim("groups", groups);
		}
		try {
			return sign(b.build());
		} catch (Exception signingFailed) {
			throw new IllegalStateException("failed to sign ID token", signingFailed);
		}
	}

	public String workloadToken(String audience, String claimName, String claimValue, Instant expiry) {
		JWTClaimsSet claims = new JWTClaimsSet.Builder().issuer(issuer).subject("workload-sa").audience(audience)
				.claim(claimName, claimValue).issueTime(Date.from(Instant.now().minusSeconds(5)))
				.expirationTime(Date.from(expiry)).build();
		try {
			return sign(claims);
		} catch (Exception signingFailed) {
			throw new IllegalStateException("failed to sign workload token", signingFailed);
		}
	}

	private String sign(JWTClaimsSet claims) throws Exception {
		SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID("stub-1").build(), claims);
		jwt.sign(new RSASSASigner(keyPair.getPrivate()));
		return jwt.serialize();
	}

	private static String param(String form, String key) {
		for (String pair : form.split("&")) {
			int eq = pair.indexOf('=');
			if (eq > 0 && java.net.URLDecoder.decode(pair.substring(0, eq), StandardCharsets.UTF_8).equals(key)) {
				return java.net.URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
			}
		}
		return null;
	}

	private static void json(com.sun.net.httpserver.HttpExchange ex, String body) throws java.io.IOException {
		json(ex, 200, body);
	}

	private static void json(com.sun.net.httpserver.HttpExchange ex, int status, String body)
			throws java.io.IOException {
		byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
		ex.getResponseHeaders().add("Content-Type", "application/json");
		ex.sendResponseHeaders(status, bytes.length);
		try (OutputStream os = ex.getResponseBody()) {
			os.write(bytes);
		}
	}

	@Override
	public void close() {
		server.stop(0);
	}
}
