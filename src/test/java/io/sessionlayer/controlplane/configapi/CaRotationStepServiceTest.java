package io.sessionlayer.controlplane.configapi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.ca.CaRotationService;
import io.sessionlayer.controlplane.ca.SigningDeadline;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.mtls.MtlsProperties;
import io.sessionlayer.controlplane.web.ApiProblemException;
import io.sessionlayer.controlplane.web.ApiProblemType;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentMatchers;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;

class CaRotationStepServiceTest {

	private static final String ACTOR = "svc-rotation-steps";
	private static final Duration SIGN_TIMEOUT = Duration.ofSeconds(8);
	private static final Duration SESSION_WAIT = Duration.ofMinutes(5).plus(SIGN_TIMEOUT);

	private final CaConfigService cas = mock(CaConfigService.class);
	private final CaConfigRepository caConfigs = mock(CaConfigRepository.class);
	private final CaRotationService rotation = mock(CaRotationService.class);
	private final AuditEventStore audit = mock(AuditEventStore.class);
	private final TransactionalOperator tx = mock(TransactionalOperator.class);
	private final MtlsProperties mtls = new MtlsProperties();
	private final SigningDeadline signing = mock(SigningDeadline.class);
	private CaRotationStepService steps;

	@BeforeEach
	void wire() {
		when(audit.recordChange(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
		when(tx.transactional(ArgumentMatchers.<Mono<CaConfig>>any())).thenAnswer(call -> call.getArgument(0));
		mtls.setHostCertTtl(Duration.ofHours(1));
		when(signing.budget()).thenReturn(SIGN_TIMEOUT);
		steps = new CaRotationStepService(cas, caConfigs, rotation, audit, tx, mtls, signing);
	}

	private static CaConfig ca(UUID id, String kind, String state, Instant createdAt, Instant updatedAt) {
		return new CaConfig(id, kind + "-ca", kind, "local", "local:x", "ecdsa-p256", state, "api", 1L, createdAt,
				updatedAt);
	}

	private CaConfig stored(String kind, String state, Instant createdAt, Instant updatedAt) {
		UUID id = UUID.randomUUID();
		CaConfig ca = ca(id, kind, state, createdAt, updatedAt);
		when(cas.get(id)).thenReturn(Mono.just(ca));
		return ca;
	}

	@ParameterizedTest
	@ValueSource(strings = {"active", "outgoing", "expired"})
	void onlyAnIncomingCaCanBePromoted(String state) {
		CaConfig ca = stored("session", state, Instant.now(), Instant.now());

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> steps.promote(ca.id(), ACTOR).block());

		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.getMessage()).contains("'" + state + "', not 'incoming'");
		verify(rotation, never()).promote(any());
	}

	/**
	 * The Control Plane cannot see the fleet's trust files; what it records is how
	 * long the key had been in the trusted set the export serves.
	 */
	@Test
	void promoteRecordsHowLongTheIncomingKeyHadBeenTrusted() {
		Instant trustedSince = Instant.parse("2026-12-07T10:00:00Z");
		// Counted from the CA's creation, when the export began listing its key, not
		// from its last edit.
		CaConfig incoming = stored("session", "incoming", trustedSince, trustedSince.plusSeconds(300));
		CaConfig promoted = ca(incoming.id(), "session", "active", trustedSince, trustedSince.plusSeconds(754));
		when(rotation.promote("session")).thenReturn(Mono.empty());
		when(caConfigs.findById(incoming.id())).thenReturn(Mono.just(promoted));

		CaConfig result = steps.promote(incoming.id(), ACTOR).block();

		assertThat(result).isEqualTo(promoted);
		verify(audit).recordChange(ACTOR, incoming.id().toString(), "ca.promote",
				Map.of("kind", "session", "incomingTrustedForSeconds", "754"), incoming, promoted);
	}

	/**
	 * Between the read and the transaction the named CA can be deleted and another
	 * rotation begun. The promote that moved the other CA is refused, and the
	 * transaction rolls it back.
	 */
	@Test
	void promoteRefusesWhenTheNamedCaIsNotTheOneThatBecameActive() {
		Instant now = Instant.now();
		CaConfig incoming = stored("session", "incoming", now, now);
		when(rotation.promote("session")).thenReturn(Mono.empty());
		when(caConfigs.findById(incoming.id())).thenReturn(Mono.empty());

		ApiProblemException deleted = catchThrowableOfType(ApiProblemException.class,
				() -> steps.promote(incoming.id(), ACTOR).block());
		assertThat(deleted.type()).isEqualTo(ApiProblemType.CONFLICT);

		when(caConfigs.findById(incoming.id()))
				.thenReturn(Mono.just(ca(incoming.id(), "session", "expired", now, now)));
		ApiProblemException moved = catchThrowableOfType(ApiProblemException.class,
				() -> steps.promote(incoming.id(), ACTOR).block());
		assertThat(moved.type()).isEqualTo(ApiProblemType.CONFLICT);
		verify(audit, never()).recordChange(any(), any(), anyString(), any(), any(), any());
	}

	@Test
	void aPromoteThatFindsNoIncomingCaIsAConflict() {
		Instant now = Instant.now();
		CaConfig incoming = stored("session", "incoming", now, now);
		when(rotation.promote("session")).thenReturn(Mono.error(new CaRotationService.NothingToPromote("session")));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> steps.promote(incoming.id(), ACTOR).block());

		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
	}

	@ParameterizedTest
	@ValueSource(strings = {"incoming", "active", "expired"})
	void onlyAnOutgoingCaCanBeDrained(String state) {
		Instant longAgo = Instant.now().minus(Duration.ofDays(1));
		CaConfig ca = stored("session", state, longAgo, longAgo);

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> steps.drain(ca.id(), ACTOR, true).block());

		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.getMessage()).contains("'" + state + "', not 'outgoing'");
		verify(rotation, never()).drain(any(CaConfig.class));
	}

	/**
	 * A session certificate lives 5 minutes, and one from a signature in flight at
	 * the promote can start up to sessionlayer.ca.sign-timeout later: the wait is
	 * both, counted from when the CA became outgoing.
	 */
	@Test
	void aSessionCaDrainsOnlyOnceItsCertificatesHaveExpired() {
		Instant outgoingSince = Instant.now().minus(Duration.ofMinutes(4));
		CaConfig early = stored("session", "outgoing", outgoingSince.minus(Duration.ofDays(1)), outgoingSince);

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> steps.drain(early.id(), ACTOR, false).block());

		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.getMessage()).contains("can be drained from " + outgoingSince.plus(SESSION_WAIT))
				.contains("force");
		// The same time as an RFC 9457 member, so a client need not parse detail.
		assertThat(problem.members()).containsEntry("drainableAt", outgoingSince.plus(SESSION_WAIT).toString());
		verify(rotation, never()).drain(any(CaConfig.class));

		CaConfig due = stored("session", "outgoing", outgoingSince.minus(Duration.ofDays(1)),
				Instant.now().minus(SESSION_WAIT).minusSeconds(5));
		drained(due);
		assertThat(steps.drain(due.id(), ACTOR, false).block().rotationState()).isEqualTo("expired");
		verify(audit).recordChange(ACTOR, due.id().toString(), "ca.drain", Map.of("kind", "session", "forced", "false",
				"drainableAt", due.updatedAt().plus(SESSION_WAIT).toString()), due, expired(due));
	}

	/** Past the certificate lifetime but inside the signing budget: still early. */
	@Test
	void theWaitCoversASignatureStillInFlightAtThePromote() {
		CaConfig early = stored("session", "outgoing", Instant.now().minus(Duration.ofDays(1)),
				Instant.now().minus(Duration.ofMinutes(5)).minusSeconds(2));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> steps.drain(early.id(), ACTOR, false).block());

		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.members()).containsEntry("drainableAt", early.updatedAt().plus(SESSION_WAIT).toString());
	}

	/**
	 * Gateways keep presenting host certificates the old key signed until they
	 * expire, so ProxyJump clients keep needing its {@code @cert-authority} line
	 * for the whole host-certificate lifetime.
	 */
	@Test
	void aHostCaDrainsOnlyAfterTheHostCertificateLifetime() {
		CaConfig early = stored("host", "outgoing", Instant.now().minus(Duration.ofDays(1)),
				Instant.now().minus(Duration.ofMinutes(59)));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> steps.drain(early.id(), ACTOR, false).block());
		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);

		CaConfig due = stored("host", "outgoing", Instant.now().minus(Duration.ofDays(1)),
				Instant.now().minus(Duration.ofMinutes(61)));
		drained(due);
		assertThat(steps.drain(due.id(), ACTOR, false).block().rotationState()).isEqualTo("expired");
	}

	@Test
	void theHostWaitFollowsTheConfiguredHostCertificateLifetime() {
		mtls.setHostCertTtl(Duration.ofMinutes(20));
		CaConfig due = stored("host", "outgoing", Instant.now().minus(Duration.ofDays(1)),
				Instant.now().minus(Duration.ofMinutes(21)));
		drained(due);

		assertThat(steps.drain(due.id(), ACTOR, false).block().rotationState()).isEqualTo("expired");
	}

	/**
	 * The user-facing CA's certificates are issued elsewhere, so their lifetime is
	 * unknown here.
	 */
	@Test
	void aUserCaDrainsAtOnce() {
		CaConfig outgoing = stored("user", "outgoing", Instant.now().minus(Duration.ofDays(1)), Instant.now());
		drained(outgoing);

		assertThat(steps.drain(outgoing.id(), ACTOR, false).block().rotationState()).isEqualTo("expired");
		verify(audit).recordChange(any(), any(), any(),
				ArgumentMatchers.argThat(detail -> "false".equals(detail.get("forced"))), any(), any());
	}

	/**
	 * The emergency path: a key believed compromised is drained at once, and the
	 * audit says so.
	 */
	@Test
	void forceDrainsEarlyAndTheAuditRecordsThatTheWaitWasSkipped() {
		CaConfig outgoing = stored("session", "outgoing", Instant.now().minus(Duration.ofDays(1)), Instant.now());
		drained(outgoing);

		assertThat(steps.drain(outgoing.id(), ACTOR, true).block().rotationState()).isEqualTo("expired");
		verify(audit).recordChange(any(), any(), any(),
				ArgumentMatchers.argThat(detail -> "true".equals(detail.get("forced"))), any(), any());
	}

	/** {@code forced} records a skipped wait, not the request flag. */
	@Test
	void aForceDrainAfterTheWaitIsNotRecordedAsForced() {
		CaConfig outgoing = stored("session", "outgoing", Instant.now().minus(Duration.ofDays(1)),
				Instant.now().minus(Duration.ofMinutes(6)));
		drained(outgoing);

		assertThat(steps.drain(outgoing.id(), ACTOR, true).block().rotationState()).isEqualTo("expired");
		verify(audit).recordChange(any(), any(), any(),
				ArgumentMatchers.argThat(detail -> "false".equals(detail.get("forced"))), any(), any());
	}

	private void drained(CaConfig outgoing) {
		when(rotation.drain(outgoing)).thenReturn(Mono.just(expired(outgoing)));
	}

	private static CaConfig expired(CaConfig outgoing) {
		return ca(outgoing.id(), outgoing.caKind(), "expired", outgoing.createdAt(), outgoing.updatedAt());
	}
}
