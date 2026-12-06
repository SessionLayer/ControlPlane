package io.sessionlayer.controlplane.ca;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import io.sessionlayer.controlplane.data.Uuids;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterial;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterialRepository;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentMatchers;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

class CaRotationServiceProvisionerTest {

	private static final String KIND = "session";

	private static CaRotationService serviceWith(List<CaKeyProvisioner> provisioners, CaConfigRepository caConfigs,
			CaKeyMaterialRepository caKeyMaterials) {
		return serviceWith(provisioners, caConfigs, caKeyMaterials, Duration.ofSeconds(10));
	}

	private static CaRotationService serviceWith(List<CaKeyProvisioner> provisioners, CaConfigRepository caConfigs,
			CaKeyMaterialRepository caKeyMaterials, Duration provisionTimeout) {
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);
		TransactionalOperator tx = mock(TransactionalOperator.class);
		when(tx.transactional(ArgumentMatchers.<Mono<CaConfig>>any())).thenAnswer(call -> call.getArgument(0));
		return new CaRotationService(caConfigs, caKeyMaterials, localCaFactory, provisioners, tx, provisionTimeout);
	}

	@Test
	void beginRotationDispatchesToTheProvisionerRegisteredForTheRequestedBackend() {
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository caKeyMaterials = mock(CaKeyMaterialRepository.class);
		when(caConfigs.save(any(CaConfig.class))).thenAnswer(call -> Mono.just(call.<CaConfig>getArgument(0)));
		when(caKeyMaterials.save(any(CaKeyMaterial.class)))
				.thenAnswer(call -> Mono.just(call.<CaKeyMaterial>getArgument(0)));
		when(caConfigs.findAll()).thenReturn(Flux.empty());
		CaRotationService service = serviceWith(List.of(fakeProvisioner("fake-backend")), caConfigs, caKeyMaterials);

		CaConfig result = service.beginRotation(KIND, "session-fake", "fake-backend", "fake:handle", "ecdsa-p256")
				.block();

		assertThat(result).isNotNull();
		assertThat(result.backend()).isEqualTo("fake-backend");
		assertThat(result.caKind()).isEqualTo(KIND);
		verify(caConfigs).save(any(CaConfig.class));
		verify(caKeyMaterials).save(any(CaKeyMaterial.class));
	}

	@Test
	void beginRotationFailsClosedWithNoProvisionerAndWritesNothing() {
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository caKeyMaterials = mock(CaKeyMaterialRepository.class);
		// A registered provisioner exists (for a DIFFERENT backend), so this proves
		// the lookup is by backend id, not merely "the list is empty".
		CaRotationService service = serviceWith(List.of(fakeProvisioner("fake-backend")), caConfigs, caKeyMaterials);

		CaRotationService.NoProvisionerForBackend error = catchThrowableOfType(
				CaRotationService.NoProvisionerForBackend.class,
				() -> service.beginRotation(KIND, "session-x", "azure_keyvault", "kv:handle", "ecdsa-p256").block());

		assertThat(error).isNotNull();
		assertThat(error.getMessage()).contains("azure_keyvault");
		verify(caConfigs, never()).save(any());
		verify(caKeyMaterials, never()).save(any());
	}

	@Test
	void provisionIncomingTimesOutAndWritesNothingWhenAProvisionerNeverReturns() {
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository caKeyMaterials = mock(CaKeyMaterialRepository.class);
		CaRotationService service = serviceWith(List.of(neverReturningProvisioner("slow-backend")), caConfigs,
				caKeyMaterials, Duration.ofMillis(200));

		CaRotationService.ProvisionTimedOut error = catchThrowableOfType(CaRotationService.ProvisionTimedOut.class,
				() -> service.provisionIncoming(KIND, "session-slow", "slow-backend", "slow:handle", "ecdsa-p256")
						.block());

		assertThat(error).isNotNull();
		// The kind and the backend, never the key reference. Nothing maps this
		// exception, so it reaches the framework's default handler and is logged
		// there - and a key service's reference carries an account identifier.
		assertThat(error.getMessage()).contains("slow-backend").contains(KIND).doesNotContain("slow:handle");
		verifyNoInteractions(caConfigs, caKeyMaterials);
	}

	/**
	 * Nodes trust only the session CA. A key that already backs the user-facing CA
	 * - for Vault, the same mount named for both kinds - would let any certificate
	 * a user can obtain log in to nodes directly, so it is refused before anything
	 * is written.
	 */
	@Test
	void aKeyAlreadyTrustedForAnotherKindIsRefusedAndNothingIsWritten() {
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository caKeyMaterials = mock(CaKeyMaterialRepository.class);
		CaConfig userCa = existing("user", "active");
		when(caConfigs.findAll()).thenReturn(Flux.just(userCa));
		when(caKeyMaterials.findByCaConfigId(userCa.id())).thenReturn(Mono.just(material(userCa, FAKE_KEY)));
		CaRotationService service = serviceWith(List.of(fakeProvisioner("fake-backend")), caConfigs, caKeyMaterials);

		CaRotationService.KeyBacksAnotherKind error = catchThrowableOfType(CaRotationService.KeyBacksAnotherKind.class,
				() -> service.beginRotation(KIND, "session-shared", "fake-backend", "fake:handle", "ecdsa-p256")
						.block());

		assertThat(error).isNotNull();
		assertThat(error.getMessage()).contains("'session' CA").contains("'user' CA's key");
		verify(caConfigs, never()).save(any());
		verify(caKeyMaterials, never()).save(any());
	}

	@Test
	void theSameKeyForTheSameKindOrForAnExpiredCaOfAnotherKindIsAccepted() {
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository caKeyMaterials = mock(CaKeyMaterialRepository.class);
		CaConfig sameKind = existing(KIND, "active");
		CaConfig expiredUser = existing("user", "expired");
		when(caConfigs.findAll()).thenReturn(Flux.just(sameKind, expiredUser));
		when(caKeyMaterials.findByCaConfigId(any())).thenAnswer(call -> Mono
				.just(material(call.getArgument(0).equals(sameKind.id()) ? sameKind : expiredUser, FAKE_KEY)));
		when(caConfigs.save(any(CaConfig.class))).thenAnswer(call -> Mono.just(call.<CaConfig>getArgument(0)));
		when(caKeyMaterials.save(any(CaKeyMaterial.class)))
				.thenAnswer(call -> Mono.just(call.<CaKeyMaterial>getArgument(0)));
		CaRotationService service = serviceWith(List.of(fakeProvisioner("fake-backend")), caConfigs, caKeyMaterials);

		assertThat(service.beginRotation(KIND, "session-again", "fake-backend", "fake:handle", "ecdsa-p256").block())
				.isNotNull();
		verify(caKeyMaterials).save(any(CaKeyMaterial.class));
	}

	/**
	 * A different key, in a container that can be switched to another key: an
	 * OpenBao mount, whose default issuer moves between the issuers on it. The key
	 * bytes differ today; the container is what must not be shared - in either
	 * direction, so whichever kind arrives second is refused.
	 */
	@Test
	void aKeyInAContainerAnotherKindAlreadyUsesIsRefusedInEitherDirection() {
		for (String[] kinds : new String[][]{{"user", "session"}, {"session", "user"}}) {
			CaConfigRepository caConfigs = mock(CaConfigRepository.class);
			CaKeyMaterialRepository caKeyMaterials = mock(CaKeyMaterialRepository.class);
			CaConfig existing = new CaConfig(Uuids.v7(), kinds[1] + "-ca", kinds[1], "fake-mounts",
					"shared/roles/" + kinds[1], "ecdsa-p256", "active", "default", 0L, null, null);
			when(caConfigs.findAll()).thenReturn(Flux.just(existing));
			when(caKeyMaterials.findByCaConfigId(existing.id()))
					.thenReturn(Mono.just(material(existing, "another-key".getBytes(StandardCharsets.UTF_8))));
			CaRotationService service = serviceWith(List.of(mountProvisioner()), caConfigs, caKeyMaterials);

			CaRotationService.KeyBacksAnotherKind error = catchThrowableOfType(
					CaRotationService.KeyBacksAnotherKind.class, () -> service.beginRotation(kinds[0], kinds[0] + "-2",
							"fake-mounts", "shared/roles/" + kinds[0], "ecdsa-p256").block());

			assertThat(error).as(kinds[0] + " after " + kinds[1]).isNotNull();
			assertThat(error.getMessage()).contains("mount 'shared'").contains("'" + kinds[1] + "' CA's key");
			verify(caConfigs, never()).save(any());
		}
	}

	@Test
	void aDifferentContainerWithADifferentKeyIsAccepted() {
		CaConfigRepository caConfigs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository caKeyMaterials = mock(CaKeyMaterialRepository.class);
		CaConfig session = new CaConfig(Uuids.v7(), "session-ca", "session", "fake-mounts", "session-mount/roles/s",
				"ecdsa-p256", "active", "default", 0L, null, null);
		when(caConfigs.findAll()).thenReturn(Flux.just(session));
		when(caKeyMaterials.findByCaConfigId(session.id()))
				.thenReturn(Mono.just(material(session, "another-key".getBytes(StandardCharsets.UTF_8))));
		when(caConfigs.save(any(CaConfig.class))).thenAnswer(call -> Mono.just(call.<CaConfig>getArgument(0)));
		when(caKeyMaterials.save(any(CaKeyMaterial.class)))
				.thenAnswer(call -> Mono.just(call.<CaKeyMaterial>getArgument(0)));
		CaRotationService service = serviceWith(List.of(mountProvisioner()), caConfigs, caKeyMaterials);

		assertThat(service.beginRotation("user", "user-2", "fake-mounts", "users-mount/roles/u", "ecdsa-p256").block())
				.isNotNull();
	}

	private static CaKeyProvisioner mountProvisioner() {
		CaKeyProvisioner keys = fakeProvisioner("fake-mounts");
		return new CaKeyProvisioner() {
			@Override
			public String backend() {
				return "fake-mounts";
			}

			@Override
			public Provisioned provision(Request request) {
				return keys.provision(request);
			}

			@Override
			public java.util.Optional<String> keyContainer(String keyReference) {
				return java.util.Optional.of("mount '" + keyReference.substring(0, keyReference.indexOf('/')) + "'");
			}
		};
	}

	private static final byte[] FAKE_KEY = "fake-public-key".getBytes(java.nio.charset.StandardCharsets.UTF_8);

	private static CaConfig existing(String kind, String state) {
		return new CaConfig(Uuids.v7(), kind + "-" + state, kind, "fake-backend", "fake:other", "ecdsa-p256", state,
				"default", 0L, null, null);
	}

	private static CaKeyMaterial material(CaConfig config, byte[] publicKey) {
		return CaKeyMaterial.createExternal(config.id(), config.name(), publicKey, "ecdsa-sha2-nistp256", null);
	}

	private static CaKeyProvisioner neverReturningProvisioner(String backend) {
		return new CaKeyProvisioner() {
			@Override
			public String backend() {
				return backend;
			}

			@Override
			public Provisioned provision(Request request) {
				try {
					// Long enough to outlast the test's own timeout many times over; the
					// thread is abandoned (Reactor's timeout() cancels downstream, not the
					// blocking call itself), not interrupted, so it must not sleep forever.
					Thread.sleep(java.time.Duration.ofSeconds(30).toMillis());
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
				}
				throw new IllegalStateException("unreachable: provisionIncoming must time out first");
			}
		};
	}

	private static CaKeyProvisioner fakeProvisioner(String backend) {
		return new CaKeyProvisioner() {
			@Override
			public String backend() {
				return backend;
			}

			@Override
			public Provisioned provision(Request request) {
				UUID configId = Uuids.v7();
				CaConfig config = new CaConfig(configId, request.caName(), request.caKind(), backend,
						request.keyReference(), request.algorithm(), request.rotationState(), "default", null, null,
						null);
				CaKeyMaterial material = CaKeyMaterial.createExternal(configId, request.caName(),
						"fake-public-key".getBytes(java.nio.charset.StandardCharsets.UTF_8), "ecdsa-sha2-nistp256",
						null);
				return new Provisioned(config, material);
			}
		};
	}
}
