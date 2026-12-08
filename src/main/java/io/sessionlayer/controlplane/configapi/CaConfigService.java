package io.sessionlayer.controlplane.configapi;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.ca.CaBackendCapabilities;
import io.sessionlayer.controlplane.ca.CaKeyProvisioner;
import io.sessionlayer.controlplane.ca.CaRotationService;
import io.sessionlayer.controlplane.ca.backend.aws.AwsKmsSignerFactory;
import io.sessionlayer.controlplane.ca.backend.aws.KmsKeyArn;
import io.sessionlayer.controlplane.ca.backend.azure.AzureKeyVaultSignerFactory;
import io.sessionlayer.controlplane.ca.backend.azure.KeyVaultKeyReference;
import io.sessionlayer.controlplane.ca.backend.external.ExternalCaKey;
import io.sessionlayer.controlplane.ca.backend.vault.VaultSshKeyReference;
import io.sessionlayer.controlplane.ca.backend.vault.VaultSshSignerFactory;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.web.ApiProblemException;
import io.sessionlayer.controlplane.web.CursorPages;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.data.relational.core.query.Criteria;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;

@Service
public class CaConfigService {

	private static final String ORIGIN_API = "api";
	private static final String ACTIVE = "active";
	private static final String AZURE_KEYVAULT = "azure_keyvault";
	private static final String AWS_KMS = "aws_kms";
	private static final String VAULT = "vault";

	private static final Set<String> API_KINDS = Set.of("user", "session", "host");

	/** The rotation states whose keys a kind trusts: never edited, only rotated. */
	private static final Set<String> TRUSTED_STATES = Set.of("incoming", ACTIVE, "outgoing");

	private final CaConfigRepository caConfigs;
	private final CaRotationService rotation;
	private final CursorPages cursorPages;
	private final AuditEventStore audit;
	private final TransactionalOperator tx;
	private final ObjectProvider<AzureKeyVaultSignerFactory> azureSignerFactory;
	private final ObjectProvider<AwsKmsSignerFactory> awsKmsSignerFactory;
	private final ObjectProvider<VaultSshSignerFactory> vaultSignerFactory;

	public CaConfigService(CaConfigRepository caConfigs, CaRotationService rotation, CursorPages cursorPages,
			AuditEventStore audit, TransactionalOperator tx,
			ObjectProvider<AzureKeyVaultSignerFactory> azureSignerFactory,
			ObjectProvider<AwsKmsSignerFactory> awsKmsSignerFactory,
			ObjectProvider<VaultSshSignerFactory> vaultSignerFactory) {
		this.caConfigs = caConfigs;
		this.rotation = rotation;
		this.cursorPages = cursorPages;
		this.audit = audit;
		this.tx = tx;
		this.azureSignerFactory = azureSignerFactory;
		this.awsKmsSignerFactory = awsKmsSignerFactory;
		this.vaultSignerFactory = vaultSignerFactory;
	}

	public Mono<CursorPages.Page<CaConfig>> list(String cursor, Integer limit) {
		return cursorPages.page(CaConfig.class, Criteria.where("caKind").in(API_KINDS), cursor, limit, CaConfig::id);
	}

	public Mono<CaConfig> get(UUID id) {
		return caConfigs.findById(id).filter(ca -> API_KINDS.contains(ca.caKind()))
				.switchIfEmpty(Mono.error(ApiProblemException.notFound("ca", id)));
	}

	/**
	 * Only ever a genuinely new CA kind: cold start provisions the three SSH kinds,
	 * so on any booted Control Plane this is otherwise a guaranteed conflict.
	 * Diagnosed ahead of the write so the 409 names the way out - rotating
	 * {@code backend} onto a different key service - instead of the generic
	 * unique-index message.
	 */
	public Mono<CaConfig> create(String actor, String name, String caKind, String backend, String keyReference,
			String algorithm) {
		String reference = validate(caKind, backend, keyReference, algorithm);
		return caConfigs.findByCaKindAndRotationState(caKind, ACTIVE).hasElement().flatMap(hasActive -> {
			if (hasActive) {
				return Mono.<CaConfig>error(ApiProblemException.conflict("the '" + caKind
						+ "' kind already has an active CA - POST /v1/cas/{caId}/rotate is how it moves onto a "
						+ "different backend, not another create"));
			}
			CaConfig ca = CaConfig.create(name, caKind, backend, reference, algorithm, ACTIVE, ORIGIN_API);
			return persist(null, ca, actor, "ca.create", name);
		});
	}

	/**
	 * {@code backend}/{@code keyReference}/{@code algorithm} describe the CA's
	 * <b>key</b>, and a key cannot be changed by editing a row: {@code update}
	 * bypasses {@link CaRotationService} entirely, so changing any of the three on
	 * an active CA would leave {@code ca_key_material} untouched while the
	 * persisted public key goes stale relative to the new reference - every
	 * certificate this CA kind issues would then fail to sign until someone
	 * rotates. Refused outright for a trusted CA - {@code UpdateCaRequest} carries
	 * only these three fields plus {@code version}, so there is nothing else a
	 * {@code PUT} on an active CA could legitimately change, and a {@code 200}
	 * would claim it did something it did not.
	 *
	 * <p>
	 * Refused even when the submitted values are byte-identical to what is already
	 * stored: this is not "reject a change", it is "this operation has nothing it
	 * is allowed to do to an active CA", and a client cannot tell which case it is
	 * in without a prior read anyway. {@code POST /v1/cas/{caId}/rotate} is the
	 * only operation that provisions a real key and re-publishes trust, so it is
	 * the only one allowed to touch them. The same holds for an incoming or
	 * outgoing CA: its key is in the trusted set nodes and clients install, and an
	 * edit would point its reference away from the pinned key that set holds. Only
	 * an expired CA, out of trust, remains editable.
	 */
	public Mono<CaConfig> update(UUID id, String actor, Long expectedVersion, String backend, String keyReference,
			String algorithm) {
		return get(id).flatMap(existing -> {
			requireVersion(expectedVersion, existing.version());
			if (TRUSTED_STATES.contains(existing.rotationState())) {
				return Mono.<CaConfig>error(ApiProblemException.conflict("the " + existing.rotationState()
						+ " CA's backend/keyReference/algorithm describe a trusted key and cannot be changed by "
						+ "update - POST /v1/cas/{caId}/rotate is how a CA's key changes"));
			}
			String reference = validate(existing.caKind(), backend, keyReference, algorithm);
			CaConfig updated = new CaConfig(existing.id(), existing.name(), existing.caKind(), backend, reference,
					algorithm, existing.rotationState(), ORIGIN_API, existing.version(), existing.createdAt(),
					existing.updatedAt());
			return persist(existing, updated, actor, "ca.update", existing.name());
		});
	}

	public Mono<Void> delete(UUID id, String actor) {
		return findForDelete(id).flatMap(target -> delete(id, target, actor));
	}

	/**
	 * The CA a delete of {@code id} would remove, as it is now, or empty when there
	 * is none. The caller authorizes on its rotation state and passes it to
	 * {@link #delete(UUID, Optional, String)}. Never an error, so a caller with no
	 * permission learns nothing from it.
	 */
	public Mono<Optional<CaConfig>> findForDelete(UUID id) {
		return caConfigs.findById(id).map(Optional::of).defaultIfEmpty(Optional.empty());
	}

	/**
	 * Whether deleting {@code target} abandons a rotation: it is a rotation's
	 * incoming CA.
	 */
	public static boolean abandonsRotation(Optional<CaConfig> target) {
		return target.filter(ca -> API_KINDS.contains(ca.caKind()) && "incoming".equals(ca.rotationState()))
				.isPresent();
	}

	/**
	 * Deletes {@code target}, exactly as {@link #findForDelete} read it: a CA that
	 * changed since (promoted, drained, edited) is a {@code 409}, never deleted on
	 * a decision made about its old state. What may be deleted follows the rotation
	 * state:
	 * <ul>
	 * <li>{@code incoming}: abandons the rotation; its key leaves the trusted set.
	 * <li>{@code active}: refused; a kind must keep a signer.
	 * <li>{@code outgoing}: refused. Its key still verifies the certificates it
	 * signed, and only a drain removes it, once those have expired or with force.
	 * <li>{@code expired}: deleted.
	 * </ul>
	 */
	public Mono<Void> delete(UUID id, Optional<CaConfig> target, String actor) {
		if (target.isEmpty()) {
			return deleteAndAudit(id, actor, null);
		}
		CaConfig existing = target.get();
		if (!API_KINDS.contains(existing.caKind())) {
			return Mono.error(ApiProblemException.notFound("ca", id));
		}
		if (ACTIVE.equals(existing.rotationState())) {
			return Mono.error(ApiProblemException
					.conflict("cannot delete the active CA of kind '" + existing.caKind() + "' - rotate first"));
		}
		if ("outgoing".equals(existing.rotationState())) {
			return Mono.error(ApiProblemException.conflict("CA " + id + " is outgoing: its key still verifies the"
					+ " certificates it signed. Drain it with POST /v1/cas/" + id + "/drain, which waits until they"
					+ " have expired; set force to drain it at once, for a key believed compromised."));
		}
		// One statement conditioned on the state and version checked above: a CA
		// promoted, drained or edited in between is not deleted, so abandoning a
		// rotation can never remove the CA that was promoted meanwhile.
		Mono<Void> body = caConfigs.deleteIfUnchanged(id, existing.rotationState(), existing.version())
				.flatMap(deleted -> deleted == 1
						? audit.recordChange(actor, id.toString(), "ca.delete", Map.of(), existing, null)
						: Mono.error(ApiProblemException
								.conflict("CA " + id + " changed while it was deleted; read it and retry")));
		return tx.transactional(body);
	}

	/**
	 * Begins a rotation of {@code id}'s kind: provisions (or adopts) the new key
	 * and stores it as the kind's {@code incoming} CA, which is trusted but signs
	 * nothing. {@link CaRotationStepService#promote} makes it active once the
	 * operator has distributed it. A kind has at most one incoming CA, so a second
	 * rotation is refused before any key is provisioned.
	 */
	public Mono<CaConfig> rotate(UUID id, String actor, String backend, String keyReference, String algorithm) {
		return get(id).flatMap(existing -> {
			String kind = existing.caKind();
			String resolvedBackend = backend != null ? backend : existing.backend();
			String resolvedKeyReference = keyReference != null ? keyReference : existing.keyReference();
			// An external CA's key says its own curve; any other backend inherits the
			// active CA's algorithm when none is named.
			String resolvedAlgorithm = algorithm != null
					? algorithm
					: CaBackendCapabilities.EXTERNAL.equals(resolvedBackend)
							? externalKey(kind, resolvedKeyReference).algorithmId()
							: existing.algorithm();
			validate(kind, resolvedBackend, resolvedKeyReference, resolvedAlgorithm);
			// Resolved BEFORE the transaction opens: provisioning does real network I/O
			// for a key-service backend and writes nothing, so it has no atomicity need
			// with the audit record below, and no R2DBC connection sits open across a
			// call to an external service.
			return requireNoIncoming(kind)
					.then(Mono.defer(() -> rotation.provisionIncoming(kind, kind + "-" + UUID.randomUUID(),
							resolvedBackend, resolvedKeyReference, resolvedAlgorithm)))
					.onErrorMap(CaRotationService.NoProvisionerForBackend.class,
							e -> ApiProblemException.conflict(e.getMessage()))
					.onErrorMap(CaKeyProvisioner.KeyRefused.class, e -> ApiProblemException.conflict(e.getMessage()))
					.flatMap(provisioned -> {
						// Atomic: storing the new key and the audit commit happen in one
						// transaction (the inner CaRotationService tx joins this outer one,
						// REQUIRED), so a rotation can never begin without its audit record.
						Mono<CaConfig> begun = rotation.persistIncoming(provisioned)
								.flatMap(incoming -> audit.recordChange(actor, incoming.id().toString(), "ca.rotate",
										Map.of("kind", kind), existing, incoming).thenReturn(incoming));
						return tx.transactional(begun)
								.onErrorMap(CaRotationService.KeyBacksAnotherKind.class,
										e -> ApiProblemException.conflict(e.getMessage()))
								.onErrorMap(DataIntegrityViolationException.class, e -> ApiProblemException
										.conflict("a concurrent rotation of the '" + kind + "' CA is in progress"));
					});
		});
	}

	/**
	 * Refuses a rotation while one is pending, naming the incoming CA and both ways
	 * out. The incoming-per-kind unique index refuses the same race this check
	 * cannot see.
	 */
	private Mono<Void> requireNoIncoming(String kind) {
		return caConfigs.findByCaKindAndRotationState(kind, "incoming")
				.flatMap(incoming -> Mono.<Void>error(ApiProblemException.conflict("the '" + kind
						+ "' kind already has an incoming CA (" + incoming.id() + "): promote it with POST /v1/cas/"
						+ incoming.id() + "/promote, or abandon the rotation with DELETE /v1/cas/" + incoming.id())))
				.then();
	}

	private Mono<Void> deleteAndAudit(UUID id, String actor, CaConfig before) {
		return tx.transactional(caConfigs.deleteById(id)
				.then(audit.recordChange(actor, id.toString(), "ca.delete", Map.of(), before, null)));
	}

	private Mono<CaConfig> persist(CaConfig before, CaConfig ca, String actor, String action, String name) {
		Mono<CaConfig> body = caConfigs.save(ca)
				.flatMap(saved -> audit
						.recordChange(actor, saved.id().toString(), action, Map.of("name", name), before, saved)
						.thenReturn(saved));
		return tx.transactional(body)
				.onErrorMap(OptimisticLockingFailureException.class,
						e -> ApiProblemException.conflict("the CA was modified concurrently (stale version)"))
				.onErrorMap(DataIntegrityViolationException.class, e -> ApiProblemException
						.conflict("a CA named '" + name + "' already exists, or its kind already has an active CA"));
	}

	/**
	 * Refuses a backend, key reference and algorithm that cannot describe a key for
	 * {@code caKind}, and returns the key reference to store: an external CA's key
	 * line without its comment, anything else as given.
	 */
	private String validate(String caKind, String backend, String keyReference, String algorithm) {
		if (CaBackendCapabilities.EXTERNAL.equals(backend)) {
			// Checked first: an external CA's key reference is a public key, and the
			// generic private-material check below would describe it wrongly.
			ExternalCaKey key = externalKey(caKind, keyReference);
			if (algorithm != null && !key.algorithmId().equals(algorithm)) {
				throw ApiProblemException.validation("the external CA key is " + key.keyType().keyTypeName() + " ("
						+ key.algorithmId() + "), not " + algorithm);
			}
			return key.line();
		}
		if (keyReference == null || keyReference.contains("PRIVATE KEY") || keyReference.contains("BEGIN ")) {
			throw ApiProblemException.validation("keyReference must be a backend key reference, not private material");
		}
		// The ca_config CHECK, and the contract enum that mirrors it, are deliberately
		// wider than what any backend can actually sign: both are widened and never
		// narrowed, so a row an upgraded deployment already holds stays readable. This
		// is the stricter gate that stops a NEW one being written, and it asks the same
		// capability table the signer asks (which records, per backend, what that
		// backend can sign). A rule restated here would be a second list, free to
		// drift from the one enforced.
		try {
			CaBackendCapabilities.validate(backend, algorithm);
		} catch (RuntimeException unsupported) {
			throw ApiProblemException.validation(unsupported.getMessage());
		}
		if (AZURE_KEYVAULT.equals(backend)) {
			validateAzureKeyReference(keyReference);
		}
		if (AWS_KMS.equals(backend)) {
			validateAwsKmsKeyReference(keyReference);
		}
		if (VAULT.equals(backend)) {
			validateVaultKeyReference(keyReference);
		}
		return keyReference;
	}

	/**
	 * An external CA backs only the user kind - the session and host CAs sign, and
	 * the Control Plane never signs through an external CA - and its key reference
	 * must be an ECDSA public-key line.
	 */
	private static ExternalCaKey externalKey(String caKind, String keyReference) {
		if (!"user".equals(caKind)) {
			throw ApiProblemException.validation("an external CA can back only the user CA: the " + caKind
					+ " CA signs, and the Control Plane never signs through an external CA");
		}
		try {
			return ExternalCaKey.parse(keyReference);
		} catch (ExternalCaKey.InvalidKey invalid) {
			throw ApiProblemException.validation(invalid.getMessage());
		}
	}

	private void validateAzureKeyReference(String keyReference) {
		AzureKeyVaultSignerFactory factory = azureSignerFactory.getIfAvailable();
		if (factory == null) {
			throw ApiProblemException.validation(
					"azure_keyvault is not configured on this Control Plane (sessionlayer.ca.azure.enabled)");
		}
		try {
			KeyVaultKeyReference.parse(keyReference, factory.vaultUri());
		} catch (KeyVaultKeyReference.InvalidKeyReference invalid) {
			throw ApiProblemException.validation(invalid.getMessage());
		}
	}

	private void validateAwsKmsKeyReference(String keyReference) {
		AwsKmsSignerFactory factory = awsKmsSignerFactory.getIfAvailable();
		if (factory == null) {
			throw ApiProblemException
					.validation("aws_kms is not configured on this Control Plane (sessionlayer.ca.aws.enabled)");
		}
		try {
			KmsKeyArn.parse(keyReference, factory.anchor());
		} catch (KmsKeyArn.InvalidKeyReference invalid) {
			throw ApiProblemException.validation(invalid.getMessage());
		}
	}

	private void validateVaultKeyReference(String keyReference) {
		if (vaultSignerFactory.getIfAvailable() == null) {
			throw ApiProblemException
					.validation("vault is not configured on this Control Plane (sessionlayer.ca.vault.enabled)");
		}
		try {
			VaultSshKeyReference.parse(keyReference);
		} catch (VaultSshKeyReference.InvalidKeyReference invalid) {
			throw ApiProblemException.validation(invalid.getMessage());
		}
	}

	private static void requireVersion(Long expected, Long actual) {
		if (expected != null && !expected.equals(actual)) {
			throw ApiProblemException.conflict("stale version " + expected + " (current " + actual + ")");
		}
	}
}
