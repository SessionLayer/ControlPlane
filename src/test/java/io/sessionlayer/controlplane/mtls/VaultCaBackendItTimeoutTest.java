package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.lang.reflect.Method;
import java.time.Duration;
import java.util.List;
import java.util.Properties;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.platform.commons.support.AnnotationSupport;
import org.junit.platform.commons.support.HierarchyTraversalMode;
import org.junit.platform.commons.support.ReflectionSupport;

/**
 * The Vault backend integration tests fail instead of hanging the run: every
 * test, and every lifecycle method that runs with them, is bounded, and a
 * timeout prints every thread's stack. A class-level {@link Timeout} reaches
 * test methods only - a lifecycle method without its own is unbounded - and the
 * thread mode it names applies to both, so a call that ignores interruption
 * cannot outlast either.
 */
class VaultCaBackendItTimeoutTest {

	private static final Duration CEILING = Duration.ofMinutes(3);

	@ParameterizedTest
	@ValueSource(classes = {HashiCorpVaultCaBackendIT.class, OpenBaoCaBackendIT.class})
	void everyTestIsBoundedOnAThreadOfItsOwn(Class<?> integrationTest) {
		Timeout timeout = AnnotationSupport.findAnnotation(integrationTest, Timeout.class).orElse(null);

		assertThat(timeout).as("a class-level @Timeout on %s", integrationTest.getSimpleName()).isNotNull();
		assertThat(duration(timeout)).isPositive().isLessThanOrEqualTo(CEILING);
		assertThat(timeout.threadMode()).isEqualTo(Timeout.ThreadMode.SEPARATE_THREAD);
	}

	@ParameterizedTest
	@ValueSource(classes = {HashiCorpVaultCaBackendIT.class, OpenBaoCaBackendIT.class})
	void everyLifecycleMethodCarriesItsOwnBound(Class<?> integrationTest) {
		List<Method> lifecycle = ReflectionSupport.findMethods(integrationTest,
				method -> Stream.of(BeforeAll.class, BeforeEach.class, AfterEach.class, AfterAll.class)
						.anyMatch(annotation -> AnnotationSupport.isAnnotated(method, annotation)),
				HierarchyTraversalMode.TOP_DOWN);

		assertThat(lifecycle).isNotEmpty().allSatisfy(method -> {
			Timeout timeout = AnnotationSupport.findAnnotation(method, Timeout.class).orElse(null);
			assertThat(timeout).as("a @Timeout on %s", method).isNotNull();
			assertThat(duration(timeout)).isPositive().isLessThanOrEqualTo(CEILING);
		});
	}

	@Test
	void aTimeoutPrintsEveryThreadsStack() throws IOException {
		Properties configuration = new Properties();
		try (InputStream in = getClass().getResourceAsStream("/junit-platform.properties")) {
			assertThat(in).as("junit-platform.properties on the test classpath").isNotNull();
			configuration.load(in);
		}

		assertThat(configuration.getProperty("junit.jupiter.execution.timeout.threaddump.enabled")).isEqualTo("true");
	}

	private static Duration duration(Timeout timeout) {
		return Duration.of(timeout.value(), timeout.unit().toChronoUnit());
	}
}
