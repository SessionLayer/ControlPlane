package io.sessionlayer.controlplane.platform;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.data.config.PlatformRole;
import io.sessionlayer.controlplane.data.config.PlatformRoleRepository;
import io.sessionlayer.controlplane.data.config.RoleBinding;
import io.sessionlayer.controlplane.data.config.RoleBindingRepository;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * A platform-RBAC decision is acted on only once it is in the audit stream.
 * When the {@code platform.authz} write fails, the failure reaches the caller,
 * for an allow and a deny alike, rather than the decision.
 */
class PlatformDecisionAuditFailureTest {

	private static final String PERMISSION = PlatformPermissions.RBAC_READ;
	private static final IllegalStateException SINK_DOWN = new IllegalStateException("audit sink unavailable");

	private final PlatformRoleRepository roles = mock(PlatformRoleRepository.class);
	private final RoleBindingRepository bindings = mock(RoleBindingRepository.class);
	private final AuditEventStore audit = mock(AuditEventStore.class);
	private final PlatformAuthorizationService service = new PlatformAuthorizationService(roles, bindings, audit,
			IdentityMatching.EMAIL);

	private final PlatformSubject granted = new PlatformSubject("alice@example.com", List.of());
	private final PlatformSubject ungranted = new PlatformSubject("mallory@example.com", List.of());

	@BeforeEach
	void aRoleGrantsThePermissionToAliceOnly() {
		PlatformRole role = PlatformRole.create("reader", List.of(PERMISSION), "test", "api");
		when(roles.findAll()).thenReturn(Flux.just(role));
		when(bindings.findAll())
				.thenReturn(Flux.just(RoleBinding.create(role.id(), "user", granted.identity(), null, "api")));
	}

	@Test
	void anAllowWhoseAuditWriteFailsSurfacesTheFailureInsteadOfTheAllow() {
		auditFails();

		StepVerifier.create(service.authorize(granted, PERMISSION, null)).verifyErrorSatisfies(
				error -> assertThat(error).isInstanceOf(DecisionNotAuditedException.class).hasCause(SINK_DOWN));
	}

	@Test
	void aDenyWhoseAuditWriteFailsSurfacesTheFailureInsteadOfTheDeny() {
		auditFails();

		StepVerifier.create(service.authorize(ungranted, PERMISSION, null)).verifyErrorSatisfies(
				error -> assertThat(error).isInstanceOf(DecisionNotAuditedException.class).hasCause(SINK_DOWN));
	}

	@Test
	void auditedDecisionsAreReturnedUnchanged() {
		when(audit.record(any(), eq(PERMISSION), eq("platform.authz"), any(), any(), any(), any()))
				.thenReturn(Mono.empty());

		StepVerifier.create(service.authorize(granted, PERMISSION, null))
				.assertNext(decision -> assertThat(decision.allowed()).isTrue()).verifyComplete();
		StepVerifier.create(service.authorize(ungranted, PERMISSION, null))
				.assertNext(decision -> assertThat(decision.allowed()).isFalse()).verifyComplete();
	}

	private void auditFails() {
		when(audit.record(any(), eq(PERMISSION), eq("platform.authz"), any(), any(), any(), any()))
				.thenReturn(Mono.error(SINK_DOWN));
	}
}
