package io.sessionlayer.controlplane.machine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.auth.AuthProperties;
import io.sessionlayer.controlplane.auth.ConsumedAssertionStore;
import io.sessionlayer.controlplane.auth.RateLimiter;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.data.runtime.ServiceAccountCredentialRepository;
import io.sessionlayer.controlplane.machine.MachineIdentityService.TokenRequest;
import io.sessionlayer.controlplane.machine.MachineIdentityService.TokenRequestDenied;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * RFC 8414 §2 issuer identifiers, and what the Control Plane does without one:
 * no metadata, and no private_key_jwt, whose audience must be that identifier
 * (RFC 7523 as updated by RFC 10070).
 */
class HttpsIssuerTest {

	@ParameterizedTest
	@ValueSource(strings = {"https://cp.example.com", "https://cp.example.com:8443"})
	void anHttpsOriginIsAnIssuerIdentifier(String issuer) {
		assertThat(properties(issuer).hasHttpsIssuer()).isTrue();
	}

	@ParameterizedTest
	@ValueSource(strings = {"sessionlayer://cp", "http://cp.example.com", "https://cp.example.com/",
			"https://cp.example.com/tenant", "https://cp.example.com?x=1", "https://cp.example.com#f",
			"https://user@cp.example.com", "https://", "not a uri"})
	void anythingElseIsNot(String issuer) {
		assertThat(properties(issuer).hasHttpsIssuer()).isFalse();
	}

	@Test
	void theShippedDefaultIsNotAnIssuerIdentifier() {
		assertThat(new MachineTokenProperties().hasHttpsIssuer()).isFalse();
	}

	@Test
	void withoutAnHttpsIssuerAnAssertionIsInvalidClientBeforeAnyLookup() {
		RateLimiter rateLimiter = mock(RateLimiter.class);
		when(rateLimiter.tryAcquire(anyString(), any(AuthProperties.RateLimit.class))).thenReturn(Mono.just(true));
		AuditEventStore audit = mock(AuditEventStore.class);
		when(audit.record(any(), any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
		ServiceAccountRepository accounts = mock(ServiceAccountRepository.class);
		MachineIdentityService service = new MachineIdentityService(accounts,
				mock(ServiceAccountCredentialRepository.class), mock(MachineTokenSigner.class),
				properties("sessionlayer://cp"), mock(ConsumedAssertionStore.class), rateLimiter, new AuthProperties(),
				audit);

		StepVerifier
				.create(service.issueToken(
						new TokenRequest("client_credentials", null,
								"urn:ietf:params:oauth:client-assertion-type:jwt-bearer", "a.b.c", null, null),
						"203.0.113.1"))
				.verifyErrorSatisfies(e -> {
					assertThat(((TokenRequestDenied) e).error()).isEqualTo("invalid_client");
					assertThat(e.getMessage()).isEqualTo("private_key_jwt_needs_https_issuer");
				});
		org.mockito.Mockito.verifyNoInteractions(accounts);
		org.mockito.Mockito.verify(audit).record(any(), any(), any(), any(), any(), any(),
				org.mockito.ArgumentMatchers.<Map<String, String>>any());
	}

	@Test
	void withoutAnHttpsIssuerThereIsNoMetadata() {
		var endpoint = new io.sessionlayer.controlplane.web.OAuthTokenEndpoint(mock(MachineIdentityService.class),
				properties("sessionlayer://cp"));
		StepVerifier
				.create(endpoint.metadata(
						org.springframework.mock.web.reactive.function.server.MockServerRequest.builder().build()))
				.assertNext(response -> assertThat(response.statusCode().value()).isEqualTo(404)).verifyComplete();

		var served = new io.sessionlayer.controlplane.web.OAuthTokenEndpoint(mock(MachineIdentityService.class),
				properties("https://cp.example.com"));
		StepVerifier
				.create(served.metadata(
						org.springframework.mock.web.reactive.function.server.MockServerRequest.builder().build()))
				.assertNext(response -> assertThat(response.statusCode().value()).isEqualTo(200)).verifyComplete();
	}

	private static MachineTokenProperties properties(String issuer) {
		MachineTokenProperties properties = new MachineTokenProperties();
		properties.setIssuer(issuer);
		return properties;
	}
}
