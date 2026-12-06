package io.sessionlayer.controlplane.ca;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import io.sessionlayer.controlplane.ca.CaKeyProvisioner.Provisioned;
import io.sessionlayer.controlplane.ca.backend.local.KekProvider;
import io.sessionlayer.controlplane.ca.backend.local.LocalCaKeyStore;
import io.sessionlayer.controlplane.ca.cert.OpenSshCertificateAssembler;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterialRepository;
import io.sessionlayer.controlplane.observability.SloMetrics;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

/**
 * FR-CA-8: the local-CA production warning appears once per CA - when the CA is
 * generated, or at startup, or on the first load of a CA this process has not
 * seen - and never again per signature. The local signer is loaded for every
 * signature, which is how the warning used to repeat.
 */
class LocalCaProductionWarningTest {

	private static final String PRODUCTION_WARNING = "local CA backend in use";
	private static final String DEV_KEK_WARNING = "local CA KEK is the built-in DEV default";

	private final ListAppender<ILoggingEvent> appender = new ListAppender<>();
	private final CaConfigRepository caConfigs = mock(CaConfigRepository.class);
	private final CaKeyMaterialRepository caKeyMaterials = mock(CaKeyMaterialRepository.class);
	private final KekProvider kek = new KekProvider(randomKek(), "test-kek", false);

	@BeforeEach
	void captureTheFactoryLog() {
		appender.start();
		factoryLogger().addAppender(appender);
	}

	@AfterEach
	void releaseTheLogger() {
		factoryLogger().detachAppender(appender);
		appender.stop();
	}

	@Test
	void aGeneratedCaWarnsOnceAcrossManySignatures() {
		LocalCaFactory factory = factory(kek);
		Provisioned session = factory.create("session", "session-ca", "active", CaKeyType.ECDSA_NISTP256.algorithmId());
		CaSignerService signers = signers(factory, session);

		for (int i = 0; i < 50; i++) {
			assertThat(signers.activeSigner("session").block()).isNotNull();
		}

		assertThat(productionWarnings()).singleElement().asString().contains("session");
	}

	@Test
	void aCaGeneratedElsewhereWarnsOnItsFirstLoadOnly() {
		Provisioned byAnotherReplica = factory(kek).create("host", "host-ca", "active",
				CaKeyType.ECDSA_NISTP256.algorithmId());
		appender.list.clear();
		CaSignerService signers = signers(factory(kek), byAnotherReplica);

		for (int i = 0; i < 50; i++) {
			signers.activeSigner("host").block();
		}

		assertThat(productionWarnings()).singleElement().asString().contains("host");
	}

	@Test
	void startupWarnsOnceForEveryLocalCaInUseAndNotAgainWhenItSigns() {
		LocalCaFactory factory = factory(kek);
		Provisioned session = factory(kek).create("session", "session-ca", "active",
				CaKeyType.ECDSA_NISTP256.algorithmId());
		Provisioned incomingUser = factory(kek).create("user", "user-ca-next", "incoming",
				CaKeyType.ECDSA_NISTP256.algorithmId());
		Provisioned expired = factory(kek).create("user", "user-ca-old", "expired",
				CaKeyType.ECDSA_NISTP256.algorithmId());
		CaConfig inKms = CaConfig.create("kms-ca", "host", "aws_kms", "arn:aws:kms:us-east-1:111122223333:key/k",
				"ecdsa-p256", "active", "default");
		appender.list.clear();
		when(caConfigs.findAll())
				.thenReturn(Flux.just(session.config(), incomingUser.config(), expired.config(), inKms));

		factory.warnForLocalCasAtStartup();
		CaSignerService signers = signers(factory, session);
		for (int i = 0; i < 20; i++) {
			signers.activeSigner("session").block();
		}

		List<String> warnings = productionWarnings();
		assertThat(warnings).hasSize(2);
		assertThat(warnings).anySatisfy(line -> assertThat(line).contains("session"));
		assertThat(warnings).anySatisfy(line -> assertThat(line).contains("user"));
	}

	@Test
	void theDevKekWarningFollowsTheSameOncePerCaRule() {
		LocalCaFactory factory = factory(new KekProvider(null, null, true));
		Provisioned session = factory.create("session", "session-ca", "active", CaKeyType.ECDSA_NISTP256.algorithmId());
		CaSignerService signers = signers(factory, session);

		for (int i = 0; i < 20; i++) {
			signers.activeSigner("session").block();
		}

		assertThat(lines(DEV_KEK_WARNING)).hasSize(1);
		assertThat(productionWarnings()).hasSize(1);
	}

	private LocalCaFactory factory(KekProvider kekProvider) {
		return new LocalCaFactory(kekProvider, new LocalCaKeyStore(), new OpenSshCertificateAssembler(), caConfigs);
	}

	@SuppressWarnings("unchecked")
	private CaSignerService signers(LocalCaFactory factory, Provisioned ca) {
		when(caConfigs.findByCaKindAndRotationState(ca.config().caKind(), "active")).thenReturn(Mono.just(ca.config()));
		when(caKeyMaterials.findByCaConfigId(ca.config().id())).thenReturn(Mono.just(ca.material()));
		return new CaSignerService(caConfigs, caKeyMaterials, factory, new SloMetrics(new SimpleMeterRegistry()),
				mock(ObjectProvider.class), mock(ObjectProvider.class), mock(ObjectProvider.class),
				new SigningDeadline(Duration.ofSeconds(8)));
	}

	private List<String> productionWarnings() {
		return lines(PRODUCTION_WARNING);
	}

	private List<String> lines(String fragment) {
		return appender.list.stream().filter(event -> event.getLevel() == Level.WARN)
				.map(ILoggingEvent::getFormattedMessage).filter(message -> message.contains(fragment)).toList();
	}

	private static Logger factoryLogger() {
		return (Logger) LoggerFactory.getLogger(LocalCaFactory.class);
	}

	private static String randomKek() {
		byte[] key = new byte[32];
		new SecureRandom().nextBytes(key);
		return Base64.getEncoder().encodeToString(key);
	}
}
