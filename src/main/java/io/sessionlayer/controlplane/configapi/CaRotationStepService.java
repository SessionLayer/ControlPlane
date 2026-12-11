package io.sessionlayer.controlplane.configapi;

import io.r2dbc.spi.R2dbcException;
import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.ca.CaRotationService;
import io.sessionlayer.controlplane.ca.SigningDeadline;
import io.sessionlayer.controlplane.ca.cert.CertificateProfiles;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.mtls.MtlsProperties;
import io.sessionlayer.controlplane.web.ApiProblemException;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;

/**
 * The two steps of a CA rotation that follow {@link CaConfigService#rotate}:
 * promoting the {@code incoming} CA once the operator has distributed its key,
 * and draining the {@code outgoing} CA once certificates its key signed can no
 * longer be valid.
 *
 * <p>
 * The Control Plane cannot see a fleet's trust files, so it cannot tell whether
 * a promote is safe. What it can say is how long the incoming key has been in
 * the trusted set the public-key export serves: that is the CA's
 * {@code trustedSince} (its creation), and the {@code ca.promote} audit detail
 * records it as {@code incomingTrustedForSeconds}.
 */
@Service
public class CaRotationStepService {

	private static final String INCOMING = "incoming";
	private static final String ACTIVE = "active";
	private static final String OUTGOING = "outgoing";

	/**
	 * SQLSTATE {@code foreign_key_violation}: the database refusing to make a CA
	 * without key material active (trigger {@code ca_config_active_has_key}).
	 * Nothing else a promote writes raises it.
	 */
	private static final String NO_KEY_MATERIAL = "23503";

	private final CaConfigService cas;
	private final CaConfigRepository caConfigs;
	private final CaRotationService rotation;
	private final AuditEventStore audit;
	private final TransactionalOperator tx;
	private final MtlsProperties mtls;
	private final SigningDeadline signing;

	public CaRotationStepService(CaConfigService cas, CaConfigRepository caConfigs, CaRotationService rotation,
			AuditEventStore audit, TransactionalOperator tx, MtlsProperties mtls, SigningDeadline signing) {
		this.cas = cas;
		this.caConfigs = caConfigs;
		this.rotation = rotation;
		this.audit = audit;
		this.tx = tx;
		this.mtls = mtls;
		this.signing = signing;
	}

	/**
	 * Makes the incoming CA {@code caId} its kind's active CA and moves the active
	 * CA to {@code outgoing}, in one transaction with the audit record.
	 */
	public Mono<CaConfig> promote(UUID caId, String actor) {
		return cas.get(caId).flatMap(incoming -> {
			if (!INCOMING.equals(incoming.rotationState())) {
				return Mono
						.<CaConfig>error(ApiProblemException.conflict("CA " + caId + " is '" + incoming.rotationState()
								+ "', not 'incoming': only a rotation's incoming CA can be promoted"));
			}
			String kind = incoming.caKind();
			// rotation.promote moves whichever CA of the kind is incoming. Between the
			// read above and the transaction, this one could have been deleted and
			// another rotation begun; promoting that one in its place is refused, and the
			// transaction rolls it back.
			Mono<CaConfig> body = rotation.promote(kind).then(Mono.defer(() -> caConfigs.findById(caId)))
					.filter(promoted -> ACTIVE.equals(promoted.rotationState()))
					.switchIfEmpty(Mono.error(() -> stoppedBeingIncoming(caId))).flatMap(promoted -> {
						long trustedFor = Duration.between(incoming.createdAt(), promoted.updatedAt()).toSeconds();
						return audit.recordChange(actor, caId.toString(), "ca.promote",
								Map.of("kind", kind, "incomingTrustedForSeconds", Long.toString(trustedFor)), incoming,
								promoted).thenReturn(promoted);
					});
			return tx.transactional(body)
					.onErrorMap(CaRotationService.NothingToPromote.class, e -> stoppedBeingIncoming(caId))
					.onErrorMap(CaRotationStepService::refusedWithoutKey, e -> noKeyMaterial(caId))
					.onErrorMap(OptimisticLockingFailureException.class, e -> concurrentRotation(kind))
					.onErrorMap(DataIntegrityViolationException.class, e -> concurrentRotation(kind));
		});
	}

	/**
	 * Moves the outgoing CA {@code caId} to {@code expired}, out of the trusted
	 * set. Refused until certificates its key signed can no longer be valid,
	 * counted from when it became outgoing, unless {@code force} is set.
	 */
	public Mono<CaConfig> drain(UUID caId, String actor, boolean force) {
		return cas.get(caId).flatMap(outgoing -> {
			if (!OUTGOING.equals(outgoing.rotationState())) {
				return Mono.<CaConfig>error(ApiProblemException.conflict("CA " + caId + " is '"
						+ outgoing.rotationState() + "', not 'outgoing': only an outgoing CA can be drained"));
			}
			Instant drainableAt = drainableAt(outgoing);
			boolean early = Instant.now().isBefore(drainableAt);
			if (early && !force) {
				return Mono.<CaConfig>error(ApiProblemException
						.conflict("the outgoing '" + outgoing.caKind() + "' CA " + caId + " can be drained from "
								+ drainableAt + ": certificates its key signed can"
								+ " be valid until then. Set force to drain it now, for a key believed compromised.")
						.withMember("drainableAt", drainableAt.toString()));
			}
			Mono<CaConfig> body = rotation.drain(outgoing)
					.flatMap(
							expired -> audit
									.recordChange(actor, caId.toString(), "ca.drain",
											Map.of("kind", outgoing.caKind(), "forced", Boolean.toString(early),
													"drainableAt", drainableAt.toString()),
											outgoing, expired)
									.thenReturn(expired));
			return tx.transactional(body).onErrorMap(OptimisticLockingFailureException.class,
					e -> ApiProblemException.conflict("CA " + caId + " was modified while it was drained"));
		});
	}

	/**
	 * When the last certificate the outgoing CA's key signed has expired. The CA
	 * became outgoing at its last update: once outgoing, a CA's row changes only by
	 * an edit through {@code PUT}, which can only move this later.
	 */
	Instant drainableAt(CaConfig outgoing) {
		return outgoing.updatedAt().plus(drainWait(outgoing.caKind()));
	}

	/**
	 * How long after a CA became outgoing its key can still have signed a valid
	 * certificate. For the session and host CAs, which the Control Plane signs
	 * with, that is the certificate lifetime plus
	 * {@code sessionlayer.ca.sign-timeout}: a signature already in flight at the
	 * promote can finish that much later, and its certificate must expire inside
	 * trust. The user-facing CA's certificates are issued outside the Control
	 * Plane, so their lifetime is unknown to it and nothing is waited for.
	 */
	Duration drainWait(String kind) {
		return switch (kind) {
			case "session" -> CertificateProfiles.DEFAULT_TTL.plus(signing.budget());
			case "host" -> mtls.getHostCertTtl().plus(signing.budget());
			default -> Duration.ZERO;
		};
	}

	private static ApiProblemException stoppedBeingIncoming(UUID caId) {
		return ApiProblemException.conflict("CA " + caId + " stopped being incoming while it was promoted");
	}

	/** Whether the error, or any of its causes, is that refusal. */
	private static boolean refusedWithoutKey(Throwable error) {
		for (Throwable cause = error; cause != null; cause = cause.getCause() == cause ? null : cause.getCause()) {
			if (cause instanceof R2dbcException r2dbc && NO_KEY_MATERIAL.equals(r2dbc.getSqlState())) {
				return true;
			}
		}
		return false;
	}

	/** Not a concurrent change: a retry is refused the same way. */
	private static ApiProblemException noKeyMaterial(UUID caId) {
		return ApiProblemException.conflict("CA " + caId + " has no key material, so it cannot sign and was not "
				+ "promoted: abandon it (DELETE /v1/cas/" + caId + ") and rotate again");
	}

	private static ApiProblemException concurrentRotation(String kind) {
		return ApiProblemException.conflict("the '" + kind + "' CA was changed concurrently; read it and retry");
	}
}
