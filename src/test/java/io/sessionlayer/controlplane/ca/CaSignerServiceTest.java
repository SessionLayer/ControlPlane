package io.sessionlayer.controlplane.ca;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.sessionlayer.controlplane.ca.CaSignerService.NoSignerAvailable;
import io.sessionlayer.controlplane.ca.backend.aws.AwsKmsSignerFactory;
import io.sessionlayer.controlplane.ca.backend.aws.KmsKeyArn;
import io.sessionlayer.controlplane.ca.backend.aws.KmsSigner;
import io.sessionlayer.controlplane.ca.backend.azure.AzureKeyVaultSignerFactory;
import io.sessionlayer.controlplane.ca.backend.azure.KeyVaultSigner;
import io.sessionlayer.controlplane.ca.backend.vault.VaultSshKeyReference;
import io.sessionlayer.controlplane.ca.backend.vault.VaultSshSignerFactory;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterial;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterialRepository;
import io.sessionlayer.controlplane.observability.SloMetrics;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;

/**
 * There is no code path from a key-service {@code ca_config} row to
 * {@link LocalCaFactory}: a CA the operator configured for Key Vault, KMS or
 * Vault must never fall back to signing from the database.
 */
class CaSignerServiceTest {

	private static KeyPair ecKeyPair() {
		try {
			KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
			g.initialize(new ECGenParameterSpec("secp256r1"));
			return g.generateKeyPair();
		} catch (Exception e) {
			throw new IllegalStateException(e);
		}
	}

	/** A well-formed Key Vault version: 32 lowercase hex characters. */
	private static final String VERSION = "abcdef0123456789abcdef0123456789";

	private static final String KEY_ARN = "arn:aws:kms:us-east-1:111122223333:key/"
			+ "1234abcd-12ab-34cd-56ef-1234567890ab";

	private static final KmsKeyArn.Anchor ANCHOR = new KmsKeyArn.Anchor("aws", "us-east-1", "111122223333");

	private static CaConfig azureConfig(String keyReference) {
		return CaConfig.create("session-ca", "session", "azure_keyvault", keyReference, "ecdsa-p256", "active",
				"default");
	}

	private static CaConfig kmsConfig(String keyReference) {
		return CaConfig.create("session-ca", "session", "aws_kms", keyReference, "ecdsa-p256", "active", "default");
	}

	private static CaKeyMaterial materialWithPublicKey(CaConfig config, ECPublicKey publicKey) {
		return CaKeyMaterial.create(config.id(), config.name(), "n/a", new byte[]{1}, new byte[12],
				publicKey.getEncoded(), "ecdsa-p256");
	}

	@SuppressWarnings("unchecked")
	private static <F> ObjectProvider<F> noFactory() {
		return mock(ObjectProvider.class);
	}

	@SuppressWarnings("unchecked")
	private static <F> ObjectProvider<F> providerReturning(F factory) {
		ObjectProvider<F> provider = mock(ObjectProvider.class);
		when(provider.getIfAvailable()).thenReturn(factory);
		return provider;
	}

	private static CaSignerService service(CaConfigRepository configs, CaKeyMaterialRepository keys,
			LocalCaFactory localCaFactory, ObjectProvider<AzureKeyVaultSignerFactory> azureFactory) {
		return service(configs, keys, localCaFactory, azureFactory, noFactory());
	}

	private static CaSignerService service(CaConfigRepository configs, CaKeyMaterialRepository keys,
			LocalCaFactory localCaFactory, ObjectProvider<AzureKeyVaultSignerFactory> azureFactory,
			ObjectProvider<AwsKmsSignerFactory> kmsFactory) {
		return service(configs, keys, localCaFactory, azureFactory, kmsFactory, noFactory());
	}

	private static CaSignerService service(CaConfigRepository configs, CaKeyMaterialRepository keys,
			LocalCaFactory localCaFactory, ObjectProvider<AzureKeyVaultSignerFactory> azureFactory,
			ObjectProvider<AwsKmsSignerFactory> kmsFactory, ObjectProvider<VaultSshSignerFactory> vaultFactory) {
		return new CaSignerService(configs, keys, localCaFactory, new SloMetrics(new SimpleMeterRegistry()),
				azureFactory, kmsFactory, vaultFactory, new SigningDeadline(Duration.ofSeconds(8)));
	}

	private static CaConfig vaultConfig(String keyReference, String algorithm) {
		return CaConfig.create("session-ca", "session", "vault", keyReference, algorithm, "active", "default");
	}

	/**
	 * An external CA's private key is not the Control Plane's to use: whatever asks
	 * it to sign is refused, and no other key answers instead.
	 */
	@Test
	void anExternalCaNeverSignsAndNeverFallsBackToAnotherKey() {
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);
		CaSignerService service = service(mock(CaConfigRepository.class), keys, localCaFactory, noFactory(),
				noFactory(), noFactory());

		StepVerifier
				.create(service.signerFor(CaConfig.create("user-external", "user", "external",
						"ecdsa-sha2-nistp256 AAAA", "ecdsa-p256", "active", "default")))
				.expectErrorSatisfies(error -> assertThat(error).isInstanceOf(NoSignerAvailable.class)
						.hasMessageContaining("only trusts").hasMessageContaining("never signs"))
				.verify();
		verifyNoInteractions(localCaFactory, keys);
	}

	@Test
	void vaultConfiguredCaWithNoVaultBeanFailsClosedAndNeverTouchesLocalCaFactoryOrKeyMaterial() {
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);

		CaSignerService service = service(mock(CaConfigRepository.class), keys, localCaFactory, noFactory(),
				noFactory(), noFactory());

		StepVerifier.create(service.signerFor(vaultConfig("ssh-session/roles/session", "ecdsa-p256")))
				.expectErrorSatisfies(error -> assertThat(error).isInstanceOf(NoSignerAvailable.class)
						.hasMessageContaining("backend=vault").hasMessageContaining("sessionlayer.ca.vault.enabled"))
				.verify();
		verifyNoInteractions(localCaFactory, keys);
	}

	@Test
	void vaultConfiguredCaWithMissingKeyMaterialFailsClosed() {
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);
		CaConfig config = vaultConfig("ssh-session/roles/session", "ecdsa-p256");
		when(keys.findByCaConfigId(config.id())).thenReturn(Mono.empty());

		CaSignerService service = service(mock(CaConfigRepository.class), keys, localCaFactory, noFactory(),
				noFactory(), providerReturning(mock(VaultSshSignerFactory.class)));

		StepVerifier.create(service.signerFor(config)).expectError(NoSignerAvailable.class).verify();
		verifyNoInteractions(localCaFactory);
	}

	@Test
	void vaultConfiguredCaWithAMalformedKeyReferenceFailsClosed() {
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		CaConfig config = vaultConfig("ssh-session/issue/session", "ecdsa-p256");
		when(keys.findByCaConfigId(config.id()))
				.thenReturn(Mono.just(materialWithPublicKey(config, (ECPublicKey) ecKeyPair().getPublic())));
		VaultSshSignerFactory factory = mock(VaultSshSignerFactory.class);

		CaSignerService service = service(mock(CaConfigRepository.class), keys, mock(LocalCaFactory.class), noFactory(),
				noFactory(), providerReturning(factory));

		StepVerifier
				.create(service.signerFor(config)).expectErrorSatisfies(error -> assertThat(error)
						.isInstanceOf(NoSignerAvailable.class).hasMessageContaining("unusable vault key_reference"))
				.verify();
		verifyNoInteractions(factory);
	}

	@Test
	void vaultConfiguredCaBuildsTheVaultSignerOverThePinnedKey() {
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);
		CaConfig config = vaultConfig("ssh-session/roles/session", "ecdsa-p256");
		ECPublicKey pinned = (ECPublicKey) ecKeyPair().getPublic();
		when(keys.findByCaConfigId(config.id())).thenReturn(Mono.just(materialWithPublicKey(config, pinned)));
		VaultSshSignerFactory factory = mock(VaultSshSignerFactory.class);
		SshCertSigner vaultSigner = mock(SshCertSigner.class);
		when(factory.signerFor(VaultSshKeyReference.parse("ssh-session/roles/session"), CaKeyType.ECDSA_NISTP256,
				pinned)).thenReturn(vaultSigner);

		CaSignerService service = service(mock(CaConfigRepository.class), keys, localCaFactory, noFactory(),
				noFactory(), providerReturning(factory));

		CertificateRequest request = mock(CertificateRequest.class);
		OpenSshCertificate certificate = mock(OpenSshCertificate.class);
		when(vaultSigner.signCertificate(request)).thenReturn(certificate);

		// Held to the signing budget, so a wrapper: it signs through the Vault signer.
		StepVerifier.create(service.signerFor(config))
				.assertNext(signer -> assertThat(signer.signCertificate(request)).isSameAs(certificate))
				.verifyComplete();
		verifyNoInteractions(localCaFactory);
	}

	/**
	 * A key service that accepts the request and never answers costs a signature
	 * the budget, not the key service's own timeouts, and fails as a retryable
	 * outage.
	 */
	@Test
	void aKeyServiceSignatureThatOutlivesTheBudgetFailsAsRetryable() throws Exception {
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		CaConfig config = vaultConfig("ssh-session/roles/session", "ecdsa-p256");
		ECPublicKey pinned = (ECPublicKey) ecKeyPair().getPublic();
		when(keys.findByCaConfigId(config.id())).thenReturn(Mono.just(materialWithPublicKey(config, pinned)));
		VaultSshSignerFactory factory = mock(VaultSshSignerFactory.class);
		SshCertSigner hanging = mock(SshCertSigner.class);
		CountDownLatch interrupted = new CountDownLatch(1);
		when(hanging.signCertificate(any())).thenAnswer(call -> {
			try {
				Thread.sleep(Duration.ofMinutes(1));
			} catch (InterruptedException expected) {
				interrupted.countDown();
			}
			return null;
		});
		when(factory.signerFor(VaultSshKeyReference.parse("ssh-session/roles/session"), CaKeyType.ECDSA_NISTP256,
				pinned)).thenReturn(hanging);
		CaSignerService service = new CaSignerService(mock(CaConfigRepository.class), keys, mock(LocalCaFactory.class),
				new SloMetrics(new SimpleMeterRegistry()), noFactory(), noFactory(), providerReturning(factory),
				new SigningDeadline(Duration.ofMillis(300)));
		SshCertSigner signer = service.signerFor(config).block();

		long started = System.nanoTime();
		Throwable thrown = catchThrowable(() -> signer.signCertificate(mock(CertificateRequest.class)));

		assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(3));
		assertThat(thrown).isInstanceOf(SigningDeadline.SignatureTimedOut.class);
		assertThat(((SigningDeadline.SignatureTimedOut) thrown).retryable()).isTrue();
		assertThat(interrupted.await(5, TimeUnit.SECONDS))
				.as("the abandoned call is interrupted, which closes its sockets").isTrue();
	}

	@Test
	void aVaultCaOnACurveVaultCannotProduceIsRefusedBeforeDispatch() {
		VaultSshSignerFactory factory = mock(VaultSshSignerFactory.class);
		CaSignerService service = service(mock(CaConfigRepository.class), mock(CaKeyMaterialRepository.class),
				mock(LocalCaFactory.class), noFactory(), noFactory(), providerReturning(factory));

		StepVerifier.create(service.signerFor(vaultConfig("ssh-session/roles/session", "ecdsa-p384")))
				.expectError(CaBackendCapabilities.AlgorithmNotSupported.class).verify();
		verifyNoInteractions(factory);
	}

	@Test
	void azureConfiguredCaWithNoAzureBeanFailsClosedAndNeverTouchesLocalCaFactoryOrKeyMaterial() {
		CaConfigRepository configs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);
		CaConfig config = azureConfig("https://myvault.vault.azure.net/keys/ssh-ca/" + VERSION);

		CaSignerService service = service(configs, keys, localCaFactory, noFactory());

		StepVerifier.create(service.signerFor(config)).expectErrorSatisfies(
				error -> assertThat(error).isInstanceOf(NoSignerAvailable.class).hasMessageContaining("Key Vault"))
				.verify();

		verifyNoInteractions(localCaFactory, keys);
	}

	@Test
	void azureConfiguredCaWithMissingKeyMaterialFailsClosed() {
		CaConfigRepository configs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);
		AzureKeyVaultSignerFactory azureFactory = mock(AzureKeyVaultSignerFactory.class);
		when(azureFactory.vaultUri()).thenReturn("https://myvault.vault.azure.net");

		CaConfig config = azureConfig("https://myvault.vault.azure.net/keys/ssh-ca/" + VERSION);
		when(keys.findByCaConfigId(config.id())).thenReturn(Mono.empty());

		CaSignerService service = service(configs, keys, localCaFactory, providerReturning(azureFactory));

		StepVerifier.create(service.signerFor(config)).expectError(NoSignerAvailable.class).verify();
		verifyNoInteractions(localCaFactory);
	}

	@Test
	void azureConfiguredCaWithAVersionLessKeyReferenceFailsClosed() {
		CaConfigRepository configs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);
		AzureKeyVaultSignerFactory azureFactory = mock(AzureKeyVaultSignerFactory.class);
		when(azureFactory.vaultUri()).thenReturn("https://myvault.vault.azure.net");

		CaConfig config = azureConfig("https://myvault.vault.azure.net/keys/ssh-ca");
		CaKeyMaterial material = materialWithPublicKey(config, (ECPublicKey) ecKeyPair().getPublic());
		when(keys.findByCaConfigId(config.id())).thenReturn(Mono.just(material));

		CaSignerService service = service(configs, keys, localCaFactory, providerReturning(azureFactory));

		StepVerifier.create(service.signerFor(config)).expectErrorSatisfies(
				error -> assertThat(error).isInstanceOf(NoSignerAvailable.class).hasMessageContaining("Key Vault"))
				.verify();
		verifyNoInteractions(localCaFactory);
	}

	@Test
	void azureConfiguredCaBuildsASignerWhenTheFactoryAndKeyMaterialAreBothPresent() {
		CaConfigRepository configs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);
		AzureKeyVaultSignerFactory azureFactory = mock(AzureKeyVaultSignerFactory.class);
		when(azureFactory.vaultUri()).thenReturn("https://myvault.vault.azure.net");
		KeyVaultSigner signerDouble = mock(KeyVaultSigner.class);
		when(azureFactory.signerFor(any(), any())).thenReturn(signerDouble);

		ECPublicKey publicKey = (ECPublicKey) ecKeyPair().getPublic();
		when(signerDouble.publicKey()).thenReturn(publicKey);
		CaConfig config = azureConfig("https://myvault.vault.azure.net/keys/ssh-ca/" + VERSION);
		CaKeyMaterial material = materialWithPublicKey(config, publicKey);
		when(keys.findByCaConfigId(config.id())).thenReturn(Mono.just(material));

		CaSignerService service = service(configs, keys, localCaFactory, providerReturning(azureFactory));

		StepVerifier.create(service.signerFor(config)).assertNext(signer -> {
			assertThat(signer.keyType()).isEqualTo(CaKeyType.ECDSA_NISTP256);
			assertThat(signer.caPublicKeyBlob()).isNotEmpty();
		}).verifyComplete();
		verifyNoInteractions(localCaFactory);
	}

	@Test
	void kmsConfiguredCaWithNoKmsBeanFailsClosedAndNeverTouchesLocalCaFactoryOrKeyMaterial() {
		CaConfigRepository configs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);

		CaSignerService service = service(configs, keys, localCaFactory, noFactory(), noFactory());

		StepVerifier.create(service.signerFor(kmsConfig(KEY_ARN)))
				.expectErrorSatisfies(
						error -> assertThat(error).isInstanceOf(NoSignerAvailable.class).hasMessageContaining("KMS"))
				.verify();

		verifyNoInteractions(localCaFactory, keys);
	}

	@Test
	void kmsConfiguredCaWithMissingKeyMaterialFailsClosed() {
		CaConfigRepository configs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);
		AwsKmsSignerFactory kmsFactory = mock(AwsKmsSignerFactory.class);
		when(kmsFactory.anchor()).thenReturn(ANCHOR);

		CaConfig config = kmsConfig(KEY_ARN);
		when(keys.findByCaConfigId(config.id())).thenReturn(Mono.empty());

		CaSignerService service = service(configs, keys, localCaFactory, noFactory(), providerReturning(kmsFactory));

		StepVerifier.create(service.signerFor(config)).expectError(NoSignerAvailable.class).verify();
		verifyNoInteractions(localCaFactory);
	}

	/**
	 * An alias is refused by {@link KmsKeyArn} at sign time as well as at the write
	 * path - a row that predates the rule, or one written around it, still cannot
	 * produce a signer.
	 */
	@Test
	void kmsConfiguredCaWithAnAliasKeyReferenceFailsClosed() {
		CaConfigRepository configs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);
		AwsKmsSignerFactory kmsFactory = mock(AwsKmsSignerFactory.class);
		when(kmsFactory.anchor()).thenReturn(ANCHOR);

		CaConfig config = kmsConfig("arn:aws:kms:us-east-1:111122223333:alias/session-ca");
		CaKeyMaterial material = materialWithPublicKey(config, (ECPublicKey) ecKeyPair().getPublic());
		when(keys.findByCaConfigId(config.id())).thenReturn(Mono.just(material));

		CaSignerService service = service(configs, keys, localCaFactory, noFactory(), providerReturning(kmsFactory));

		StepVerifier.create(service.signerFor(config))
				.expectErrorSatisfies(
						error -> assertThat(error).isInstanceOf(NoSignerAvailable.class).hasMessageContaining("KMS"))
				.verify();
		verifyNoInteractions(localCaFactory);
	}

	@Test
	void kmsConfiguredCaNamingAnotherAccountFailsClosed() {
		CaConfigRepository configs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);
		AwsKmsSignerFactory kmsFactory = mock(AwsKmsSignerFactory.class);
		when(kmsFactory.anchor()).thenReturn(ANCHOR);

		CaConfig config = kmsConfig("arn:aws:kms:us-east-1:999988887777:key/1234abcd-12ab-34cd-56ef-1234567890ab");
		CaKeyMaterial material = materialWithPublicKey(config, (ECPublicKey) ecKeyPair().getPublic());
		when(keys.findByCaConfigId(config.id())).thenReturn(Mono.just(material));

		CaSignerService service = service(configs, keys, localCaFactory, noFactory(), providerReturning(kmsFactory));

		StepVerifier.create(service.signerFor(config)).expectError(NoSignerAvailable.class).verify();
		verifyNoInteractions(localCaFactory);
	}

	/**
	 * This message is logged at WARN on every certificate request the CA takes, and
	 * the reference it describes comes out of {@code ca_config} rather than from a
	 * caller - so unlike the write path's {@code 422}, echoing it would write the
	 * AWS account id into the Control Plane's log at request volume. The failure
	 * still has to say which rule broke, or an operator cannot act on it.
	 */
	@Test
	void anUnusableKmsReferenceIsReportedWithoutTheAccountId() {
		CaConfigRepository configs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);
		AwsKmsSignerFactory kmsFactory = mock(AwsKmsSignerFactory.class);
		when(kmsFactory.anchor()).thenReturn(ANCHOR);

		CaConfig config = kmsConfig("arn:aws:kms:us-east-1:999988887777:key/1234abcd-12ab-34cd-56ef-1234567890ab");
		when(keys.findByCaConfigId(config.id()))
				.thenReturn(Mono.just(materialWithPublicKey(config, (ECPublicKey) ecKeyPair().getPublic())));

		CaSignerService service = service(configs, keys, localCaFactory, noFactory(), providerReturning(kmsFactory));

		StepVerifier.create(service.signerFor(config))
				.expectErrorSatisfies(error -> assertThat(error.getMessage()).doesNotContain("999988887777")
						.doesNotContain("111122223333").doesNotContain("arn:aws:kms").contains("session-ca")
						.contains("account-id"))
				.verify();
	}

	@Test
	void kmsConfiguredCaBuildsASignerWhenTheFactoryAndKeyMaterialAreBothPresent() {
		CaConfigRepository configs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);
		AwsKmsSignerFactory kmsFactory = mock(AwsKmsSignerFactory.class);
		when(kmsFactory.anchor()).thenReturn(ANCHOR);
		KmsSigner signerDouble = mock(KmsSigner.class);
		when(kmsFactory.signerFor(any(), any())).thenReturn(signerDouble);

		ECPublicKey publicKey = (ECPublicKey) ecKeyPair().getPublic();
		when(signerDouble.publicKey()).thenReturn(publicKey);
		CaConfig config = kmsConfig(KEY_ARN);
		when(keys.findByCaConfigId(config.id())).thenReturn(Mono.just(materialWithPublicKey(config, publicKey)));

		CaSignerService service = service(configs, keys, localCaFactory, noFactory(), providerReturning(kmsFactory));

		StepVerifier.create(service.signerFor(config)).assertNext(signer -> {
			assertThat(signer.keyType()).isEqualTo(CaKeyType.ECDSA_NISTP256);
			assertThat(signer.caPublicKeyBlob()).isNotEmpty();
		}).verifyComplete();
		verifyNoInteractions(localCaFactory);
	}

	@Test
	void localBackendDispatchIsUnaffected() {
		CaConfigRepository configs = mock(CaConfigRepository.class);
		CaKeyMaterialRepository keys = mock(CaKeyMaterialRepository.class);
		LocalCaFactory localCaFactory = mock(LocalCaFactory.class);
		SshCertSigner localSigner = mock(SshCertSigner.class);

		CaConfig config = CaConfig.create("session-ca", "session", "local", "local:id", "ecdsa-p256", "active",
				"default");
		CaKeyMaterial material = materialWithPublicKey(config, (ECPublicKey) ecKeyPair().getPublic());
		when(keys.findByCaConfigId(config.id())).thenReturn(Mono.just(material));
		when(localCaFactory.load(config, material)).thenReturn(localSigner);

		CaSignerService service = service(configs, keys, localCaFactory, noFactory());

		StepVerifier.create(service.signerFor(config)).expectNext(localSigner).verifyComplete();
	}
}
