package io.sessionlayer.controlplane.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.platform.DecisionNotAuditedException;
import io.sessionlayer.controlplane.platform.PlatformAuthorization;
import io.sessionlayer.controlplane.platform.PlatformDecision;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

class MetricsAuthorizationManagerTest {

	private final PlatformAuthorization platformAuthorization = mock(PlatformAuthorization.class);
	private final MetricsAuthorizationManager manager = new MetricsAuthorizationManager(platformAuthorization);

	@Test
	void aDecisionThatCouldNotBeAuditedIsAnErrorNotADeny() {
		DecisionNotAuditedException unaudited = new DecisionNotAuditedException(new IllegalStateException("down"));
		decisionIs(Mono.error(unaudited));

		StepVerifier.create(manager.authorize(scraper(), null))
				.verifyErrorSatisfies(error -> assertThat(error).isSameAs(unaudited));
	}

	@Test
	void aDenyIsStillADeny() {
		decisionIs(Mono.just(new PlatformDecision(false, PlatformDecision.Reason.NO_GRANTING_BINDING, null, null)));

		StepVerifier.create(manager.authorize(scraper(), null))
				.assertNext(result -> assertThat(result.isGranted()).isFalse()).verifyComplete();
	}

	@Test
	void anyOtherAuthorizationFailureStillDenies() {
		decisionIs(Mono.error(new IllegalStateException("unexpected")));

		StepVerifier.create(manager.authorize(scraper(), null))
				.assertNext(result -> assertThat(result.isGranted()).isFalse()).verifyComplete();
	}

	private void decisionIs(Mono<PlatformDecision> decision) {
		when(platformAuthorization.authorize(any(), eq(PlatformPermissions.METRICS_READ), any())).thenReturn(decision);
	}

	private static Mono<Authentication> scraper() {
		TestingAuthenticationToken token = new TestingAuthenticationToken(
				new AuthenticatedPrincipal("svc-scraper", List.of(), AuthMethod.CLIENT_CREDENTIALS), null);
		token.setAuthenticated(true);
		return Mono.just(token);
	}
}
