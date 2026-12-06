package io.sessionlayer.controlplane.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Properties;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.support.DefaultListableBeanFactory;
import org.springframework.beans.factory.support.RootBeanDefinition;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.task.TaskSchedulingAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.ClassPathScanningCandidateComponentProvider;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.core.type.filter.AnnotationTypeFilter;
import org.springframework.scheduling.annotation.EnableScheduling;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.scheduling.concurrent.ThreadPoolTaskScheduler;
import org.springframework.stereotype.Component;
import org.springframework.util.ClassUtils;

/**
 * Every {@code @Scheduled} job shares ONE scheduling pool, and audit
 * partitioning on that pool is authz-availability-critical: a missed partition
 * fails audit inserts, which rolls back allow txs - a fail-closed outage. The
 * pool is sized to the jobs the context registers, so a new job gets its own
 * thread without anyone remembering to raise a number.
 */
class SchedulingPoolSizingTest {

	private final ApplicationContextRunner contexts = new ApplicationContextRunner()
			.withConfiguration(AutoConfigurations.of(TaskSchedulingAutoConfiguration.class))
			.withUserConfiguration(Scheduling.class);

	@Test
	void everyScheduledJobGetsItsOwnThread() {
		contexts.withPropertyValues("spring.task.scheduling.pool.size=2").withBean(TwoJobs.class)
				.withBean(ThreeJobs.class)
				.run(context -> assertThat(corePoolSize(context.getBean(ThreadPoolTaskScheduler.class))).isEqualTo(5));
	}

	@Test
	void theConfiguredSizeIsAFloor() {
		contexts.withPropertyValues("spring.task.scheduling.pool.size=10").withBean(TwoJobs.class)
				.run(context -> assertThat(corePoolSize(context.getBean(ThreadPoolTaskScheduler.class))).isEqualTo(10));
	}

	@Test
	void theCountMatchesTheProductionJobCensus() {
		List<Class<?>> components = scheduledComponents();
		DefaultListableBeanFactory beanFactory = new DefaultListableBeanFactory();
		components.forEach(type -> beanFactory.registerBeanDefinition(type.getName(), new RootBeanDefinition(type)));

		long declared = components.stream().flatMap(type -> Arrays.stream(type.getDeclaredMethods()))
				.filter(method -> method.isAnnotationPresent(Scheduled.class)).count();
		assertThat(declared).isPositive();
		assertThat(SchedulingPoolConfiguration.scheduledJobCount(beanFactory)).isEqualTo(declared);
	}

	@Test
	void theShippedFloorStaysAtLeastFour() throws IOException {
		Properties properties = new Properties();
		properties.load(new StringReader(Files.readString(Path.of("src/main/resources/application.properties"))));
		String poolSize = properties.getProperty("spring.task.scheduling.pool.size");
		assertThat(poolSize).as("spring.task.scheduling.pool.size must be set explicitly").isNotBlank();
		assertThat(Integer.parseInt(poolSize.trim())).isGreaterThanOrEqualTo(4);
	}

	private static int corePoolSize(ThreadPoolTaskScheduler scheduler) {
		return scheduler.getScheduledThreadPoolExecutor().getCorePoolSize();
	}

	private static List<Class<?>> scheduledComponents() {
		ClassPathScanningCandidateComponentProvider provider = new ClassPathScanningCandidateComponentProvider(false);
		provider.addIncludeFilter(new AnnotationTypeFilter(Component.class));
		return provider.findCandidateComponents("io.sessionlayer.controlplane").stream()
				.<Class<?>>map(definition -> ClassUtils.resolveClassName(definition.getBeanClassName(), null))
				.filter(type -> Arrays.stream(type.getDeclaredMethods())
						.anyMatch(method -> method.isAnnotationPresent(Scheduled.class)))
				.toList();
	}

	@Configuration(proxyBeanMethods = false)
	@EnableScheduling
	@Import(SchedulingPoolConfiguration.class)
	static class Scheduling {
	}

	static class TwoJobs {

		@Scheduled(fixedDelay = 3_600_000, initialDelay = 3_600_000)
		void first() {
		}

		@Scheduled(fixedDelay = 3_600_000, initialDelay = 3_600_000)
		void second() {
		}
	}

	static class ThreeJobs {

		@Scheduled(fixedDelay = 3_600_000, initialDelay = 3_600_000)
		@Scheduled(cron = "0 0 3 1 * *")
		void twice() {
		}

		@Scheduled(fixedDelay = 3_600_000, initialDelay = 3_600_000)
		void once() {
		}
	}
}
