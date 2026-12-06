package io.sessionlayer.controlplane.machine;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.auth.AuthProperties;
import io.sessionlayer.controlplane.auth.ConsumedAssertionStore;
import io.sessionlayer.controlplane.auth.RateLimiter;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.data.runtime.ServiceAccountCredentialRepository;
import io.sessionlayer.controlplane.machine.MachineIdentityService.TokenRequest;
import io.sessionlayer.controlplane.machine.MachineIdentityService.TokenRequestDenied;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * A refused token request is answered as a refusal only once its denial is in
 * the audit stream. When the write fails, the failure reaches the caller rather
 * than an ordinary, unaudited refusal.
 */
class TokenDenialAuditFailureTest {

	private static final IllegalStateException SINK_DOWN = new IllegalStateException("audit sink unavailable");

	private final RateLimiter rateLimiter = mock(RateLimiter.class);
	private final AuditEventStore audit = mock(AuditEventStore.class);
	private final MachineTokenSigner signer = mock(MachineTokenSigner.class);

	private MachineIdentityService service() {
		MachineTokenProperties properties = new MachineTokenProperties();
		properties.setIssuer("https://cp.example.com");
		return new MachineIdentityService(mock(ServiceAccountRepository.class),
				mock(ServiceAccountCredentialRepository.class), signer, properties, mock(ConsumedAssertionStore.class),
				rateLimiter, new AuthProperties(), audit);
	}

	@Test
	void aRefusalWhoseAuditWriteFailsSurfacesTheFailureInsteadOfTheRefusal() {
		when(rateLimiter.tryAcquire(anyString(), any(AuthProperties.RateLimit.class))).thenReturn(Mono.just(true));
		when(audit.record(any(AuditEventStore.AuditRecord.class))).thenReturn(Mono.error(SINK_DOWN));

		StepVerifier.create(service().issueToken(unsupportedGrant(), "203.0.113.1"))
				.verifyErrorSatisfies(error -> assertThat(error).isSameAs(SINK_DOWN));
		verifyNoInteractions(signer);
	}

	@Test
	void aRateLimitedRefusalWhoseAuditWriteFailsSurfacesTheFailureToo() {
		when(rateLimiter.tryAcquire(anyString(), any(AuthProperties.RateLimit.class))).thenReturn(Mono.just(false));
		when(audit.record(any(AuditEventStore.AuditRecord.class))).thenReturn(Mono.error(SINK_DOWN));

		StepVerifier.create(service().issueToken(unsupportedGrant(), "203.0.113.1"))
				.verifyErrorSatisfies(error -> assertThat(error).isSameAs(SINK_DOWN));
		verifyNoInteractions(signer);
	}

	@Test
	void anAuditedRefusalIsStillAnOrdinaryRefusal() {
		when(rateLimiter.tryAcquire(anyString(), any(AuthProperties.RateLimit.class))).thenReturn(Mono.just(true));
		when(audit.record(any(AuditEventStore.AuditRecord.class))).thenReturn(Mono.empty());

		StepVerifier.create(service().issueToken(unsupportedGrant(), "203.0.113.1")).verifyErrorSatisfies(
				error -> assertThat(((TokenRequestDenied) error).error()).isEqualTo("unsupported_grant_type"));
	}

	private static TokenRequest unsupportedGrant() {
		return new TokenRequest("password", "svc-unknown", null, null, "wrong", null);
	}
}
