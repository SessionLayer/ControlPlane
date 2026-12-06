package io.sessionlayer.controlplane.security;

import io.sessionlayer.controlplane.authz.Identities;
import io.sessionlayer.controlplane.groups.GroupSnapshotService;
import io.sessionlayer.controlplane.machine.MachineTokenProperties;
import io.sessionlayer.controlplane.machine.MachineTokenSigner;
import io.sessionlayer.controlplane.oidc.IdTokenValidator;
import io.sessionlayer.controlplane.oidc.IdpJwtDecoder;
import io.sessionlayer.controlplane.oidc.OidcProperties;
import io.sessionlayer.controlplane.oidc.ResolvedIdentity;
import java.util.List;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.ReactiveAuthenticationManager;
import org.springframework.security.authentication.ReactiveAuthenticationManagerResolver;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.SecurityWebFiltersOrder;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.NimbusReactiveJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtIssuerReactiveAuthenticationManagerResolver;
import org.springframework.security.oauth2.server.resource.authentication.JwtReactiveAuthenticationManager;
import org.springframework.security.oauth2.server.resource.web.server.authentication.ServerBearerTokenAuthenticationConverter;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.security.web.server.authentication.ServerAuthenticationConverter;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

@Configuration(proxyBeanMethods = false)
@EnableWebFluxSecurity
@EnableConfigurationProperties({SecurityProperties.class, OidcProperties.class, MachineTokenProperties.class,
		io.sessionlayer.controlplane.auth.AuthProperties.class})
public class SecurityConfiguration {

	private static final Logger LOG = LoggerFactory.getLogger(SecurityConfiguration.class);

	private static final java.util.Set<String> OAUTH_ENDPOINTS = java.util.Set.of("/v1/oauth2/token",
			"/.well-known/oauth-authorization-server");

	static final String[] PUBLIC_PATHS = {"/v1/healthz", "/v1/version", "/actuator/health", "/actuator/health/**",
			"/actuator/info", "/v1/auth/verify", "/v1/auth/verify/confirm", "/v1/auth/callback",
			"/.well-known/oauth-authorization-server"};

	// Both shapes are listed because management.endpoints.web.exposure.include
	// exposes metrics AND prometheus - the same meters by two routes, so gating one
	// alone closes nothing. The health and info endpoints stay public above, so
	// Kubernetes probes are untouched.
	static final String[] METRICS_PATHS = {"/actuator/prometheus", "/actuator/prometheus/**", "/actuator/metrics",
			"/actuator/metrics/**"};

	@Bean
	PasswordEncoder passwordEncoder() {
		return new BCryptPasswordEncoder();
	}

	@Bean
	SecurityWebFilterChain restSecurityFilterChain(ServerHttpSecurity http,
			ReactiveAuthenticationManagerResolver<ServerWebExchange> jwtManagerResolver, SecurityProperties security,
			PasswordEncoder passwordEncoder, MetricsAuthorizationManager metricsAuthorization) {
		http.csrf(ServerHttpSecurity.CsrfSpec::disable).formLogin(ServerHttpSecurity.FormLoginSpec::disable)
				.logout(ServerHttpSecurity.LogoutSpec::disable).httpBasic(ServerHttpSecurity.HttpBasicSpec::disable)
				.authorizeExchange(ex -> ex.pathMatchers(PUBLIC_PATHS).permitAll()
						.pathMatchers(HttpMethod.POST, "/v1/oauth2/token", "/v1/auth/backchannel-logout",
								"/v1/bootstrap/claim")
						.permitAll().pathMatchers(METRICS_PATHS).access(metricsAuthorization).anyExchange()
						.authenticated())
				.oauth2ResourceServer(oauth2 -> oauth2.authenticationManagerResolver(jwtManagerResolver)
						.bearerTokenConverter(bearerTokensOutsideOAuthEndpoints()));

		SecurityProperties.BasicAuth basic = security.getBasicAuth();
		basic.validateIfEnabled();
		if (basic.isEnabled()) {
			LOG.warn("HTTP Basic escape hatch ENABLED: a discouraged operator fallback that is not part of the API "
					+ "contract. It admits only requests from the source CIDRs {}. Disable it in normal "
					+ "operation.", basic.getAllowedCidrs());
			http.addFilterAt(new BasicEscapeHatchFilter(basic, passwordEncoder), SecurityWebFiltersOrder.HTTP_BASIC);
		}
		return http.build();
	}

	/**
	 * The token endpoint authenticates clients itself (RFC 6749 §2.3) and answers a
	 * bad Authorization header with invalid_client; a bearer token is not a client
	 * credential, so the resource server must not intercept it there with a Bearer
	 * challenge. Everywhere else bearer tokens are read as usual.
	 */
	private static ServerAuthenticationConverter bearerTokensOutsideOAuthEndpoints() {
		ServerBearerTokenAuthenticationConverter bearer = new ServerBearerTokenAuthenticationConverter();
		return exchange -> OAUTH_ENDPOINTS.contains(exchange.getRequest().getPath().pathWithinApplication().value())
				? Mono.empty()
				: bearer.convert(exchange);
	}

	/** Unknown issuer → no manager → fail-closed token rejection. */
	@Bean
	ReactiveAuthenticationManagerResolver<ServerWebExchange> jwtManagerResolver(IdpJwtDecoder idpDecoder,
			IdTokenValidator idTokenValidator, OidcProperties oidc, MachineTokenSigner machineTokenSigner,
			MachineTokenProperties machine, GroupSnapshotService groupSnapshots) {
		ReactiveAuthenticationManager idpManager = idpManager(idpDecoder, idTokenValidator, groupSnapshots);
		ReactiveAuthenticationManager cpManager = cpMachineTokenManager(machineTokenSigner, machine);
		ReactiveAuthenticationManagerResolver<String> byIssuer = issuer -> {
			if (oidc.isEnabled() && issuer.equals(oidc.getIssuer())) {
				return Mono.just(idpManager);
			}
			if (issuer.equals(machine.getIssuer())) {
				return Mono.just(cpManager);
			}
			return Mono.empty();
		};
		return new JwtIssuerReactiveAuthenticationManagerResolver(byIssuer);
	}

	private ReactiveAuthenticationManager idpManager(IdpJwtDecoder idpDecoder, IdTokenValidator idTokenValidator,
			GroupSnapshotService groupSnapshots) {
		JwtReactiveAuthenticationManager manager = new JwtReactiveAuthenticationManager(idpDecoder);
		manager.setJwtAuthenticationConverter(jwt -> {
			ResolvedIdentity resolved;
			try {
				resolved = idTokenValidator.resolve(jwt);
			} catch (IdTokenValidator.InvalidIdToken unusable) {
				// A token the browser sign-in would refuse (no identity claim, an
				// unverified email) is an invalid bearer too: 401, never a 500.
				return Mono.error(new org.springframework.security.oauth2.server.resource.InvalidBearerTokenException(
						unusable.getMessage()));
			}
			RestAuthenticationToken token = new RestAuthenticationToken(
					new AuthenticatedPrincipal(resolved.identity(), resolved.groups(), AuthMethod.OIDC_BEARER));
			// A validated IdP bearer (the Dashboard's sign-in) is also a group
			// assertion for SSH authorization. The capture never fails the request.
			// A bearer without the groups claim asserts nothing: whoever requested
			// the token chose its scopes, and "no claim" must not read as "no groups".
			return groupSnapshots.observeBearer(resolved.identity(), idTokenValidator.groupsClaim(jwt.getClaims()),
					jwt.getIssuedAt(), jwt.getSubject()).thenReturn(token);
		});
		return manager;
	}

	private ReactiveAuthenticationManager cpMachineTokenManager(MachineTokenSigner signer,
			MachineTokenProperties machine) {
		NimbusReactiveJwtDecoder decoder = NimbusReactiveJwtDecoder.withSecretKey(signer.verificationKey())
				.macAlgorithm(org.springframework.security.oauth2.jose.jws.MacAlgorithm.HS256).build();
		org.springframework.security.oauth2.core.OAuth2TokenValidator<org.springframework.security.oauth2.jwt.Jwt> audience = jwt -> jwt
				.getAudience() != null && jwt.getAudience().contains(machine.getAudience())
						? org.springframework.security.oauth2.core.OAuth2TokenValidatorResult.success()
						: org.springframework.security.oauth2.core.OAuth2TokenValidatorResult
								.failure(new org.springframework.security.oauth2.core.OAuth2Error("invalid_token"));
		decoder.setJwtValidator(new org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator<>(
				new org.springframework.security.oauth2.jwt.JwtTimestampValidator(machine.getClockSkew()),
				new org.springframework.security.oauth2.jwt.JwtIssuerValidator(machine.getIssuer()), audience));
		JwtReactiveAuthenticationManager manager = new JwtReactiveAuthenticationManager(decoder);
		manager.setJwtAuthenticationConverter(jwt -> {
			if (!"machine".equals(jwt.getClaimAsString("token_type"))) {
				return Mono.error(new org.springframework.security.oauth2.server.resource.InvalidBearerTokenException(
						"not a machine token"));
			}
			List<String> groups = jwt.getClaimAsStringList("groups");
			// The token's sub is the account name; the principal is in the service-account
			// namespace so no account name can equal a person's identity.
			return Mono.just(
					new RestAuthenticationToken(new AuthenticatedPrincipal(Identities.serviceAccount(jwt.getSubject()),
							groups == null ? List.of() : groups, AuthMethod.CLIENT_CREDENTIALS)));
		});
		return manager;
	}
}
