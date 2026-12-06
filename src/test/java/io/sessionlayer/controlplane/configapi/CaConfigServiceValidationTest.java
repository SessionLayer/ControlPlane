package io.sessionlayer.controlplane.configapi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.ca.CaKeyProvisioner;
import io.sessionlayer.controlplane.ca.CaRotationService;
import io.sessionlayer.controlplane.ca.backend.aws.AwsKmsSignerFactory;
import io.sessionlayer.controlplane.ca.backend.aws.KmsKeyArn;
import io.sessionlayer.controlplane.ca.backend.azure.AzureKeyVaultSignerFactory;
import io.sessionlayer.controlplane.ca.backend.vault.VaultSshSignerFactory;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterial;
import io.sessionlayer.controlplane.web.ApiProblemException;
import io.sessionlayer.controlplane.web.ApiProblemType;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentMatchers;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;

/**
 * The {@code ca_config.algorithm} CHECK, and the contract enum mirroring it,
 * admit backend/algorithm pairs no signer can produce; the service is the
 * stricter gate that refuses to store a new one. Without it such a pair is
 * accepted, persisted, and then throws in the signer as a 500 long after the
 * write. Both axes matter: the algorithm (ed25519, RSA) and the curve (a cloud
 * backend signs P-256 only).
 *
 * <p>
 * The refusal cases build the service with <b>null</b> collaborators on
 * purpose: a rejection that arrived even one step later would dereference a
 * null repository, so "nothing is written" is proven by construction rather
 * than asserted.
 */
class CaConfigServiceValidationTest {

	private static final String ACTOR = "operator";
	private static final String KEY_REFERENCE = "local:handle";
	/** A real Key Vault version shape (32 lowercase hex characters). */
	private static final String AZURE_KEY_VERSION = "0123456789abcdef0123456789abcdef";
	private static final String VAULT_REFERENCE = "ssh-session/roles/session";

	private static CaConfigService withNoCollaborators() {
		return new CaConfigService(null, null, null, null, null, null, null, null);
	}

	private static ObjectProvider<AzureKeyVaultSignerFactory> azureConfiguredFor(String vaultUri) {
		AzureKeyVaultSignerFactory factory = mock(AzureKeyVaultSignerFactory.class);
		when(factory.vaultUri()).thenReturn(vaultUri);
		@SuppressWarnings("unchecked")
		ObjectProvider<AzureKeyVaultSignerFactory> provider = mock(ObjectProvider.class);
		when(provider.getIfAvailable()).thenReturn(factory);
		return provider;
	}

	private static ObjectProvider<AzureKeyVaultSignerFactory> azureNotConfigured() {
		@SuppressWarnings("unchecked")
		ObjectProvider<AzureKeyVaultSignerFactory> provider = mock(ObjectProvider.class);
		when(provider.getIfAvailable()).thenReturn(null);
		return provider;
	}

	private static ObjectProvider<AwsKmsSignerFactory> awsKmsConfigured() {
		AwsKmsSignerFactory factory = mock(AwsKmsSignerFactory.class);
		when(factory.anchor()).thenReturn(new KmsKeyArn.Anchor("aws", "us-east-1", "111122223333"));
		@SuppressWarnings("unchecked")
		ObjectProvider<AwsKmsSignerFactory> provider = mock(ObjectProvider.class);
		when(provider.getIfAvailable()).thenReturn(factory);
		return provider;
	}

	private static ObjectProvider<VaultSshSignerFactory> vaultConfigured() {
		@SuppressWarnings("unchecked")
		ObjectProvider<VaultSshSignerFactory> provider = mock(ObjectProvider.class);
		when(provider.getIfAvailable()).thenReturn(mock(VaultSshSignerFactory.class));
		return provider;
	}

	private static ObjectProvider<VaultSshSignerFactory> vaultNotConfigured() {
		@SuppressWarnings("unchecked")
		ObjectProvider<VaultSshSignerFactory> provider = mock(ObjectProvider.class);
		when(provider.getIfAvailable()).thenReturn(null);
		return provider;
	}

	private static ObjectProvider<AwsKmsSignerFactory> awsKmsNotConfigured() {
		@SuppressWarnings("unchecked")
		ObjectProvider<AwsKmsSignerFactory> provider = mock(ObjectProvider.class);
		when(provider.getIfAvailable()).thenReturn(null);
		return provider;
	}

	@ParameterizedTest
	@ValueSource(strings = {"ed25519", "rsa-2048", "rsa-4096"})
	void anUnassemblableAlgorithmIsRefusedOnCreateBeforeAnythingIsWritten(String algorithm) {
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class, () -> withNoCollaborators()
				.create(ACTOR, "ca-" + algorithm, "user", "local", KEY_REFERENCE, algorithm));

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
		assertThat(problem.type().status().value()).isEqualTo(422);
		assertThat(problem.getMessage()).contains(algorithm);
	}

	/**
	 * update()'s algorithm gate applies to an expired row too - a trusted CA is
	 * refused for a different reason before this rule is even reached, so this is
	 * exercised on an expired row, the only shape update() can still write.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"ed25519", "rsa-2048", "rsa-4096"})
	void anUnassemblableAlgorithmIsRefusedOnUpdateToo(String algorithm) {
		UUID id = UUID.randomUUID();
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		when(caConfigs.findById(id)).thenReturn(Mono.just(expiredSessionCa(id)));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(caConfigs, null, null, null, null, null, null, null)
						.update(id, ACTOR, 0L, "local", KEY_REFERENCE, algorithm).block());

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
		assertThat(problem.getMessage()).contains(algorithm);
		verify(caConfigs, never()).save(any());
	}

	/**
	 * An algorithm outside the CHECK entirely never reaches Postgres either: a
	 * constraint violation would surface as a 409, not the documented 422.
	 */
	@Test
	void anUnknownAlgorithmIsRefusedRatherThanLeftToTheDatabaseCheck() {
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> withNoCollaborators().create(ACTOR, "ca-x", "user", "local", KEY_REFERENCE, "p-384"));

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
	}

	@Test
	void aNullAlgorithmIsRefused() {
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> withNoCollaborators().create(ACTOR, "ca-null", "user", "local", KEY_REFERENCE, null));

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
	}

	/**
	 * Asserted on {@code local}: a key-service backend also checks that it is
	 * configured on this Control Plane, which this test does not set up.
	 */
	@Test
	void theRefusalNamesTheBackendThatCannotProduceTheAlgorithm() {
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> withNoCollaborators().create(ACTOR, "ca-local-ed", "user", "local", KEY_REFERENCE, "ed25519"));

		assertThat(problem).isNotNull();
		assertThat(problem.getMessage()).contains("local").contains("ed25519");
	}

	/**
	 * The curve axis, which the algorithm axis alone leaves open: a key-service
	 * backend signs P-256 only, so a P-384/P-521 row on one would be stored and
	 * then throw in the signer - the same store-then-500 the assemblability rule
	 * closes for ed25519 and RSA (FR-CA-4).
	 */
	@ParameterizedTest
	@ValueSource(strings = {"ecdsa-p384", "ecdsa-p521"})
	void aCurveVaultCannotProduceIsRefusedBeforeAnythingIsWritten(String curve) {
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(null, null, null, null, null, null, null, vaultConfigured()).create(ACTOR,
						"ca-vault-" + curve, "user", "vault", VAULT_REFERENCE, curve));

		assertThat(problem).as(curve).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
		assertThat(problem.type().status().value()).isEqualTo(422);
		assertThat(problem.getMessage()).contains("vault").contains(curve).contains("ecdsa-p256");
	}

	@Test
	void createRefusesVaultWhenNoVaultIsConfiguredOnThisControlPlane() {
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(null, null, null, null, null, null, null, vaultNotConfigured()).create(ACTOR,
						"ca-vault-unconfigured", "user", "vault", VAULT_REFERENCE, "ecdsa-p256"));

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
		assertThat(problem.getMessage()).contains("vault is not configured");
	}

	@ParameterizedTest
	@ValueSource(strings = {"ssh-session/sign/session", "ssh-session", "../sys/roles/root"})
	void createRefusesAVaultKeyReferenceThatIsNotAMountAndRole(String keyReference) {
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(null, null, null, null, null, null, null, vaultConfigured()).create(ACTOR,
						"ca-vault-bad-ref", "user", "vault", keyReference, "ecdsa-p256"));

		assertThat(problem).as(keyReference).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
		assertThat(problem.type().status().value()).isEqualTo(422);
	}

	@Test
	void privateKeyMaterialIsStillRefusedAheadOfTheAlgorithmRule() {
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class, () -> withNoCollaborators()
				.create(ACTOR, "ca-pem", "user", "local", "-----BEGIN PRIVATE KEY-----", "ed25519"));

		assertThat(problem).isNotNull();
		assertThat(problem.getMessage()).contains("private material");
	}

	@ParameterizedTest
	@ValueSource(strings = {"ecdsa-p256", "ecdsa-p384", "ecdsa-p521"})
	void everyCurveTheLocalBackendSignsIsAcceptedAndReachesTheWrite(String algorithm) {
		assertThat(accepts("local", algorithm).algorithm()).isEqualTo(algorithm);
	}

	private static CaConfig accepts(String backend, String algorithm) {
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		AuditEventStore audit = mock(AuditEventStore.class);
		TransactionalOperator tx = mock(TransactionalOperator.class);
		when(caConfigs.findByCaKindAndRotationState(any(), any())).thenReturn(Mono.empty());
		when(caConfigs.save(any(CaConfig.class))).thenAnswer(call -> Mono.just(call.<CaConfig>getArgument(0)));
		when(audit.recordChange(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
		when(tx.transactional(ArgumentMatchers.<Mono<CaConfig>>any())).thenAnswer(call -> call.getArgument(0));

		CaConfig saved = new CaConfigService(caConfigs, null, null, audit, tx, null, null, null)
				.create(ACTOR, "ca-" + backend + "-" + algorithm, "user", backend, KEY_REFERENCE, algorithm).block();

		assertThat(saved).isNotNull();
		verify(caConfigs).save(any(CaConfig.class));
		return saved;
	}

	/**
	 * Cold start provisions the three SSH kinds, so on any booted Control Plane a
	 * second create for the same kind is a guaranteed conflict. The pre-commit
	 * check names the way out - rotate - instead of the generic unique-index
	 * message, and never reaches the write.
	 */
	@Test
	void createRefusesAnExistingActiveKindWithA409NamingRotate() {
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		when(caConfigs.findByCaKindAndRotationState("user", "active")).thenReturn(Mono.just(existingActive("user")));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(caConfigs, null, null, null, null, null, null, null)
						.create(ACTOR, "ca-dup", "user", "local", KEY_REFERENCE, "ecdsa-p256").block());

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.type().status().value()).isEqualTo(409);
		assertThat(problem.getMessage()).contains("/v1/cas/{caId}/rotate").contains("user");
		verify(caConfigs, never()).save(any());
	}

	@Test
	void rotateRefusesVaultWhenItIsNotConfiguredBeforeAnythingIsWritten() {
		UUID id = UUID.randomUUID();
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		CaRotationService rotation = mock(CaRotationService.class);
		when(caConfigs.findById(id)).thenReturn(Mono.just(activeSessionCa(id)));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(caConfigs, rotation, null, null, null, null, null, vaultNotConfigured())
						.rotate(id, ACTOR, "vault", VAULT_REFERENCE, null).block());

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
		assertThat(problem.type().status().value()).isEqualTo(422);
		assertThat(problem.getMessage()).contains("vault is not configured");
		verifyNoInteractions(rotation);
	}

	/**
	 * The mount or role in Vault cannot back the CA (wrong key type, a role that
	 * would sign outside the profile, Vault unreachable). The operator fixes it in
	 * Vault, so it is a conflict with the backend's state, named in the answer.
	 */
	@Test
	void rotateMapsAKeyTheBackendRefusedToA409NamingTheProblem() {
		UUID id = UUID.randomUUID();
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		CaRotationService rotation = mock(CaRotationService.class);
		when(caConfigs.findById(id)).thenReturn(Mono.just(activeSessionCa(id)));
		when(caConfigs.findByCaKindAndRotationState("session", "incoming")).thenReturn(Mono.empty());
		when(rotation.provisionIncoming(eq("session"), any(), eq("vault"), eq(VAULT_REFERENCE), eq("ecdsa-p256")))
				.thenReturn(Mono.error(new CaKeyProvisioner.KeyRefused(
						"the Vault role ssh-session/roles/session must set allow_user_key_ids=true")));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(caConfigs, rotation, null, null, null, null, null, vaultConfigured())
						.rotate(id, ACTOR, "vault", VAULT_REFERENCE, "ecdsa-p256").block());

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.getMessage()).contains("allow_user_key_ids=true");
		verify(rotation, never()).persistIncoming(any());
	}

	@Test
	void rotateMapsAKeyThatAlreadyBacksAnotherKindToA409() {
		UUID id = UUID.randomUUID();
		CaConfig existing = activeSessionCa(id);
		CaConfig incoming = new CaConfig(UUID.randomUUID(), "session-ca-2", "session", "vault", VAULT_REFERENCE,
				"ecdsa-p256", "incoming", "default", null, null, null);
		CaKeyProvisioner.Provisioned provisioned = provisioned(incoming);
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		CaRotationService rotation = mock(CaRotationService.class);
		TransactionalOperator tx = mock(TransactionalOperator.class);
		when(caConfigs.findById(id)).thenReturn(Mono.just(existing));
		when(rotation.provisionIncoming(eq("session"), any(), eq("vault"), eq(VAULT_REFERENCE), eq("ecdsa-p256")))
				.thenReturn(Mono.just(provisioned));
		when(rotation.persistIncoming(provisioned))
				.thenReturn(Mono.error(new CaRotationService.KeyBacksAnotherKind("session", "user")));
		when(caConfigs.findByCaKindAndRotationState("session", "incoming")).thenReturn(Mono.empty());
		when(tx.transactional(ArgumentMatchers.<Mono<CaConfig>>any())).thenAnswer(call -> call.getArgument(0));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(caConfigs, rotation, null, null, tx, null, null, vaultConfigured())
						.rotate(id, ACTOR, "vault", VAULT_REFERENCE, "ecdsa-p256").block());

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.getMessage()).contains("'user' CA's key");
	}

	/**
	 * A backend {@code CaBackendCapabilities} says this build can sign, but with no
	 * {@link CaKeyProvisioner} wired for it, is an operator-actionable
	 * misconfiguration, not a server bug: a plain 500 would tell the operator
	 * nothing. Mapped to 409 naming the remedy (configure the backend) rather than
	 * reporting which properties are or are not set.
	 */
	@Test
	void rotateMapsNoProvisionerForBackendToA409NamingTheRemedy() {
		UUID id = UUID.randomUUID();
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		CaRotationService rotation = mock(CaRotationService.class);
		when(caConfigs.findById(id)).thenReturn(Mono.just(activeSessionCa(id)));
		when(caConfigs.findByCaKindAndRotationState("session", "incoming")).thenReturn(Mono.empty());
		// provisionIncoming errors before persistIncoming/audit are ever reached
		// (flatMap defers, unlike a `.then(...)` argument), so neither needs stubbing
		// here.
		when(rotation.provisionIncoming(eq("session"), any(), eq("azure_keyvault"), any(), eq("ecdsa-p256")))
				.thenReturn(Mono.error(new CaRotationService.NoProvisionerForBackend("azure_keyvault")));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(caConfigs, rotation, null, null, null,
						azureConfiguredFor("https://sl.vault.azure.net"), null, null)
						.rotate(id, ACTOR, "azure_keyvault", "https://sl.vault.azure.net/keys/k/" + AZURE_KEY_VERSION,
								"ecdsa-p256")
						.block());

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.type().status().value()).isEqualTo(409);
		assertThat(problem.getMessage()).contains("azure_keyvault").contains("Configure the backend");
	}

	@Test
	void rotateDefaultsOmittedOverridesToTheActiveCasCurrentValues() {
		UUID id = UUID.randomUUID();
		CaConfig existing = activeSessionCa(id);
		CaConfig incoming = new CaConfig(UUID.randomUUID(), "session-ca-2", "session", "local", "local:x", "ecdsa-p256",
				"incoming", "default", null, null, null);
		CaKeyProvisioner.Provisioned provisioned = provisioned(incoming);

		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		CaRotationService rotation = mock(CaRotationService.class);
		AuditEventStore audit = mock(AuditEventStore.class);
		TransactionalOperator tx = mock(TransactionalOperator.class);
		when(caConfigs.findById(id)).thenReturn(Mono.just(existing));
		when(caConfigs.findByCaKindAndRotationState("session", "incoming")).thenReturn(Mono.empty());
		when(rotation.provisionIncoming(eq("session"), any(), eq("local"), eq("local:x"), eq("ecdsa-p256")))
				.thenReturn(Mono.just(provisioned));
		when(rotation.persistIncoming(provisioned)).thenReturn(Mono.just(incoming));
		when(audit.recordChange(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
		when(tx.transactional(ArgumentMatchers.<Mono<CaConfig>>any())).thenAnswer(call -> call.getArgument(0));

		CaConfig result = new CaConfigService(caConfigs, rotation, null, audit, tx, null, null, null)
				.rotate(id, ACTOR, null, null, null).block();

		assertThat(result).isEqualTo(incoming);
		verify(rotation).provisionIncoming(eq("session"), any(), eq("local"), eq("local:x"), eq("ecdsa-p256"));
	}

	/**
	 * A rotation stops at {@code incoming}: the new key is trusted but signs
	 * nothing until the operator promotes it, so nodes can learn it first.
	 */
	@Test
	void rotateStoresTheNewKeyAsIncomingAndPromotesNothing() {
		UUID id = UUID.randomUUID();
		CaConfig existing = activeSessionCa(id);
		CaConfig incoming = new CaConfig(UUID.randomUUID(), "session-ca-2", "session", "local", "local:x", "ecdsa-p256",
				"incoming", "api", 0L, null, null);
		CaKeyProvisioner.Provisioned provisioned = provisioned(incoming);
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		CaRotationService rotation = mock(CaRotationService.class);
		AuditEventStore audit = mock(AuditEventStore.class);
		TransactionalOperator tx = mock(TransactionalOperator.class);
		when(caConfigs.findById(id)).thenReturn(Mono.just(existing));
		when(caConfigs.findByCaKindAndRotationState("session", "incoming")).thenReturn(Mono.empty());
		when(rotation.provisionIncoming(eq("session"), any(), eq("local"), eq("local:x"), eq("ecdsa-p256")))
				.thenReturn(Mono.just(provisioned));
		when(rotation.persistIncoming(provisioned)).thenReturn(Mono.just(incoming));
		when(audit.recordChange(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
		when(tx.transactional(ArgumentMatchers.<Mono<CaConfig>>any())).thenAnswer(call -> call.getArgument(0));

		CaConfig result = new CaConfigService(caConfigs, rotation, null, audit, tx, null, null, null)
				.rotate(id, ACTOR, null, null, null).block();

		assertThat(result.rotationState()).isEqualTo("incoming");
		verify(rotation, never()).promote(any());
		verify(audit).recordChange(ACTOR, incoming.id().toString(), "ca.rotate", Map.of("kind", "session"), existing,
				incoming);
	}

	/**
	 * A kind has at most one incoming CA. A second rotation is refused before any
	 * key is provisioned, and the refusal names the pending CA and both ways out.
	 */
	@Test
	void rotateRefusesWhileARotationIsPendingBeforeProvisioningAnything() {
		UUID id = UUID.randomUUID();
		UUID pendingId = UUID.randomUUID();
		CaConfig pending = new CaConfig(pendingId, "session-ca-2", "session", "local", "local:x", "ecdsa-p256",
				"incoming", "api", 0L, null, null);
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		CaRotationService rotation = mock(CaRotationService.class);
		when(caConfigs.findById(id)).thenReturn(Mono.just(activeSessionCa(id)));
		when(caConfigs.findByCaKindAndRotationState("session", "incoming")).thenReturn(Mono.just(pending));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(caConfigs, rotation, null, null, null, null, null, null)
						.rotate(id, ACTOR, null, null, null).block());

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.getMessage()).contains("/v1/cas/" + pendingId + "/promote")
				.contains("DELETE /v1/cas/" + pendingId);
		verifyNoInteractions(rotation);
	}

	private static CaKeyProvisioner.Provisioned provisioned(CaConfig config) {
		CaKeyMaterial material = CaKeyMaterial.create(config.id(), config.name(), "kek:test", new byte[]{1},
				new byte[12], new byte[]{2}, "ecdsa-sha2-nistp256");
		return new CaKeyProvisioner.Provisioned(config, material);
	}

	@Test
	void rotateHonorsExplicitBackendAndKeyReferenceOverridesRatherThanIgnoringThem() {
		UUID id = UUID.randomUUID();
		CaConfig existing = activeSessionCa(id);
		String newKeyReference = "https://sl.vault.azure.net/keys/session-key/" + AZURE_KEY_VERSION;
		CaConfig incoming = new CaConfig(UUID.randomUUID(), "session-ca-2", "session", "azure_keyvault",
				newKeyReference, "ecdsa-p256", "incoming", "default", null, null, null);
		CaKeyProvisioner.Provisioned provisioned = provisioned(incoming);

		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		CaRotationService rotation = mock(CaRotationService.class);
		AuditEventStore audit = mock(AuditEventStore.class);
		TransactionalOperator tx = mock(TransactionalOperator.class);
		when(caConfigs.findById(id)).thenReturn(Mono.just(existing));
		when(rotation.provisionIncoming(eq("session"), any(), eq("azure_keyvault"), eq(newKeyReference),
				eq("ecdsa-p256"))).thenReturn(Mono.just(provisioned));
		when(rotation.persistIncoming(provisioned)).thenReturn(Mono.just(incoming));
		when(caConfigs.findByCaKindAndRotationState("session", "incoming")).thenReturn(Mono.empty());
		when(audit.recordChange(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
		when(tx.transactional(ArgumentMatchers.<Mono<CaConfig>>any())).thenAnswer(call -> call.getArgument(0));

		CaConfig result = new CaConfigService(caConfigs, rotation, null, audit, tx,
				azureConfiguredFor("https://sl.vault.azure.net"), null, null)
				.rotate(id, ACTOR, "azure_keyvault", newKeyReference, "ecdsa-p256").block();

		assertThat(result.backend()).isEqualTo("azure_keyvault");
		assertThat(result.keyReference()).isEqualTo(newKeyReference);
		verify(rotation).provisionIncoming(eq("session"), any(), eq("azure_keyvault"), eq(newKeyReference),
				eq("ecdsa-p256"));
	}

	/**
	 * {@code update} bypasses {@link CaRotationService} entirely, so changing an
	 * active CA's backend/keyReference/algorithm through it leaves
	 * {@code ca_key_material} untouched - the persisted public key goes stale
	 * relative to the new key_reference, and every certificate this CA kind issues
	 * fails to sign until someone rotates. Those three fields describe the CA's
	 * key, and a key cannot be changed by editing a row: only rotation (which
	 * provisions/adopts a real key and re-publishes trust) may change them. The
	 * practical effect is that {@code PUT} on an active CA is a no-op, since those
	 * three are the only fields it can ever change - that is the correct shape, not
	 * an oversight.
	 */
	@Test
	void updateRefusesToChangeAnActiveCasBackend() {
		UUID id = UUID.randomUUID();
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		when(caConfigs.findById(id)).thenReturn(Mono.just(activeSessionCa(id)));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(caConfigs, null, null, null, null, null, null, null).update(id, ACTOR, 0L,
						"azure_keyvault", "https://sl.vault.azure.net/keys/k/" + AZURE_KEY_VERSION, "ecdsa-p256")
						.block());

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.type().status().value()).isEqualTo(409);
		assertThat(problem.getMessage()).contains("/v1/cas/{caId}/rotate");
		verify(caConfigs, never()).save(any());
	}

	@Test
	void updateRefusesToChangeAnActiveCasKeyReference() {
		UUID id = UUID.randomUUID();
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		when(caConfigs.findById(id)).thenReturn(Mono.just(activeSessionCa(id)));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(caConfigs, null, null, null, null, null, null, null)
						.update(id, ACTOR, 0L, "local", "local:a-different-row", "ecdsa-p256").block());

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.type().status().value()).isEqualTo(409);
		assertThat(problem.getMessage()).contains("/v1/cas/{caId}/rotate");
		verify(caConfigs, never()).save(any());
	}

	/**
	 * Refuses even a byte-identical resubmission: the rule is "an active CA's key
	 * fields are not update()'s to touch", not "only a different value is refused"
	 * - a client cannot tell which case it is in without a prior read, and the
	 * correct move either way is rotate (or no call at all).
	 */
	@Test
	void updateRefusesAnActiveCaEvenWhenTheSubmittedValuesAlreadyMatch() {
		UUID id = UUID.randomUUID();
		CaConfig existing = activeSessionCa(id);
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		when(caConfigs.findById(id)).thenReturn(Mono.just(existing));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(caConfigs, null, null, null, null, null, null, null)
						.update(id, ACTOR, 0L, existing.backend(), existing.keyReference(), existing.algorithm())
						.block());

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		verify(caConfigs, never()).save(any());
	}

	/**
	 * An incoming or outgoing CA's key is in the trusted set nodes and clients
	 * install. An edit would point its reference away from the pinned key that set
	 * holds, so only a rotation changes it.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"incoming", "outgoing"})
	void updateRefusesToChangeTheKeyOfACaInTheTrustedSet(String state) {
		CaConfig trusted = sessionCaIn(state);
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		when(caConfigs.findById(trusted.id())).thenReturn(Mono.just(trusted));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(caConfigs, null, null, null, null, null, null, null)
						.update(trusted.id(), ACTOR, 3L, "local", "local:rotated", "ecdsa-p256").block());

		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.getMessage()).contains(state).contains("/v1/cas/{caId}/rotate");
		verify(caConfigs, never()).save(any());
	}

	@Test
	void updateStillEditsAnExpiredCa() {
		UUID id = UUID.randomUUID();
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		AuditEventStore audit = mock(AuditEventStore.class);
		TransactionalOperator tx = mock(TransactionalOperator.class);
		when(caConfigs.findById(id)).thenReturn(Mono.just(expiredSessionCa(id)));
		when(caConfigs.save(any(CaConfig.class))).thenAnswer(call -> Mono.just(call.<CaConfig>getArgument(0)));
		when(audit.recordChange(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
		when(tx.transactional(ArgumentMatchers.<Mono<CaConfig>>any())).thenAnswer(call -> call.getArgument(0));

		CaConfig result = new CaConfigService(caConfigs, null, null, audit, tx, null, null, null)
				.update(id, ACTOR, 0L, "local", "local:rotated", "ecdsa-p384").block();

		assertThat(result.backend()).isEqualTo("local");
		assertThat(result.keyReference()).isEqualTo("local:rotated");
		assertThat(result.algorithm()).isEqualTo("ecdsa-p384");
		verify(caConfigs).save(any(CaConfig.class));
	}

	@Test
	void createRefusesAVersionLessAzureKeyReferenceAtTheWritePath() {
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(null, null, null, null, null,
						azureConfiguredFor("https://sl.vault.azure.net"), null, null).create(ACTOR, "ca-azkv-unpinned",
								"user", "azure_keyvault", "https://sl.vault.azure.net/keys/session-ca", "ecdsa-p256"));

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
		assertThat(problem.type().status().value()).isEqualTo(422);
		assertThat(problem.getMessage()).contains("version");
	}

	@Test
	void createRefusesAWrongVaultAzureKeyReferenceAtTheWritePath() {
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(null, null, null, null, null,
						azureConfiguredFor("https://sl.vault.azure.net"), null, null).create(ACTOR,
								"ca-azkv-wrongvault", "user", "azure_keyvault",
								"https://someone-elses-vault.vault.azure.net/keys/k/"
										+ "0123456789abcdef0123456789abcdef",
								"ecdsa-p256"));

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
		assertThat(problem.type().status().value()).isEqualTo(422);
		assertThat(problem.getMessage()).contains("not the configured Key Vault");
	}

	@Test
	void createRefusesAzureKeyvaultWhenNoVaultIsConfiguredOnThisControlPlane() {
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(null, null, null, null, null, azureNotConfigured(), null, null).create(ACTOR,
						"ca-azkv-unconfigured", "user", "azure_keyvault",
						"https://sl.vault.azure.net/keys/k/0123456789abcdef0123456789abcdef", "ecdsa-p256"));

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
		assertThat(problem.getMessage()).contains("not configured");
	}

	@Test
	void createRefusesAnAliasKeyReferenceAtTheWritePath() {
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(null, null, null, null, null, null, awsKmsConfigured(), null).create(ACTOR,
						"ca-kms-alias", "user", "aws_kms", "arn:aws:kms:us-east-1:111122223333:alias/session-ca",
						"ecdsa-p256"));

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
		assertThat(problem.type().status().value()).isEqualTo(422);
		assertThat(problem.getMessage()).contains("alias");
	}

	@Test
	void createRefusesAForeignAccountKeyArnAtTheWritePath() {
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(null, null, null, null, null, null, awsKmsConfigured(), null).create(ACTOR,
						"ca-kms-wrongaccount", "user", "aws_kms",
						"arn:aws:kms:us-east-1:999988887777:key/1234abcd-12ab-34cd-56ef-1234567890ab", "ecdsa-p256"));

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
		assertThat(problem.type().status().value()).isEqualTo(422);
		assertThat(problem.getMessage()).contains("only the configured account, region and partition are permitted");
	}

	@Test
	void createRefusesAwsKmsWhenNoKmsIsConfiguredOnThisControlPlane() {
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(null, null, null, null, null, null, awsKmsNotConfigured(), null).create(ACTOR,
						"ca-kms-unconfigured", "user", "aws_kms",
						"arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab", "ecdsa-p256"));

		assertThat(problem).isNotNull();
		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
		assertThat(problem.getMessage()).contains("not configured");
	}

	private static CaConfig sessionCaIn(String state) {
		return new CaConfig(UUID.randomUUID(), "session-ca-" + state, "session", "local", "local:x", "ecdsa-p256",
				state, "api", 3L, null, null);
	}

	/**
	 * An outgoing CA's key still verifies the certificates it signed. A delete
	 * would drop it from the trusted set at once, skipping the drain's wait, so it
	 * is refused and names the drain.
	 */
	@Test
	void deleteRefusesAnOutgoingCaAndNamesTheDrain() {
		CaConfig outgoing = sessionCaIn("outgoing");
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		AuditEventStore audit = mock(AuditEventStore.class);

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(caConfigs, null, null, audit, null, null, null, null)
						.delete(outgoing.id(), Optional.of(outgoing), ACTOR).block());

		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.getMessage()).contains("/v1/cas/" + outgoing.id() + "/drain").contains("force");
		verify(caConfigs, never()).deleteIfUnchanged(any(), any(), anyLong());
		verify(caConfigs, never()).deleteById(any(UUID.class));
		verifyNoInteractions(audit);
	}

	@Test
	void deleteStillRefusesTheActiveCa() {
		CaConfig active = sessionCaIn("active");
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(caConfigs, null, null, null, null, null, null, null)
						.delete(active.id(), Optional.of(active), ACTOR).block());

		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		verify(caConfigs, never()).deleteIfUnchanged(any(), any(), anyLong());
	}

	/**
	 * An incoming CA (an abandoned rotation) and an expired one are deleted as they
	 * were read: one statement conditioned on that state and version, not a delete
	 * of whatever the id names by then.
	 */
	@ParameterizedTest
	@ValueSource(strings = {"incoming", "expired"})
	void deleteRemovesTheCaExactlyAsItWasRead(String state) {
		CaConfig target = sessionCaIn(state);
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		AuditEventStore audit = mock(AuditEventStore.class);
		TransactionalOperator tx = mock(TransactionalOperator.class);
		when(caConfigs.deleteIfUnchanged(target.id(), state, 3L)).thenReturn(Mono.just(1));
		when(audit.recordChange(any(), any(), any(), any(), any(), any())).thenReturn(Mono.empty());
		when(tx.transactional(ArgumentMatchers.<Mono<Void>>any())).thenAnswer(call -> call.getArgument(0));

		new CaConfigService(caConfigs, null, null, audit, tx, null, null, null)
				.delete(target.id(), Optional.of(target), ACTOR).block();

		verify(caConfigs).deleteIfUnchanged(target.id(), state, 3L);
		verify(caConfigs, never()).deleteById(any(UUID.class));
		verify(audit).recordChange(ACTOR, target.id().toString(), "ca.delete", Map.of(), target, null);
	}

	/**
	 * Promoted or edited since it was read (and authorized): a conflict, not a
	 * delete.
	 */
	@Test
	void deleteOfACaThatChangedSinceItWasReadIsAConflict() {
		CaConfig incoming = sessionCaIn("incoming");
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		AuditEventStore audit = mock(AuditEventStore.class);
		TransactionalOperator tx = mock(TransactionalOperator.class);
		when(caConfigs.deleteIfUnchanged(incoming.id(), "incoming", 3L)).thenReturn(Mono.just(0));
		when(tx.transactional(ArgumentMatchers.<Mono<Void>>any())).thenAnswer(call -> call.getArgument(0));

		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> new CaConfigService(caConfigs, null, null, audit, tx, null, null, null)
						.delete(incoming.id(), Optional.of(incoming), ACTOR).block());

		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.getMessage()).contains("changed while it was deleted");
		verifyNoInteractions(audit);
	}

	@Test
	void onlyAnApiKindsIncomingCaAbandonsARotation() {
		assertThat(CaConfigService.abandonsRotation(Optional.of(sessionCaIn("incoming")))).isTrue();
		for (String state : List.of("active", "outgoing", "expired")) {
			assertThat(CaConfigService.abandonsRotation(Optional.of(sessionCaIn(state)))).as(state).isFalse();
		}
		CaConfig mtlsIncoming = new CaConfig(UUID.randomUUID(), "mtls-ca", "mtls", "local", "local:x", "ecdsa-p256",
				"incoming", "default", 0L, null, null);
		assertThat(CaConfigService.abandonsRotation(Optional.of(mtlsIncoming))).isFalse();
		assertThat(CaConfigService.abandonsRotation(Optional.empty())).isFalse();
	}

	private static CaConfig activeSessionCa(UUID id) {
		return new CaConfig(id, "session-ca", "session", "local", "local:x", "ecdsa-p256", "active", "api", 0L, null,
				null);
	}

	private static CaConfig expiredSessionCa(UUID id) {
		return new CaConfig(id, "session-ca-old", "session", "local", "local:x", "ecdsa-p256", "expired", "api", 0L,
				null, null);
	}

	private static CaConfig existingActive(String kind) {
		return new CaConfig(UUID.randomUUID(), "ca-" + kind, kind, "local", "local:existing", "ecdsa-p256", "active",
				"api", 0L, null, null);
	}
}
