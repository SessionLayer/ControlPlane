package io.sessionlayer.controlplane.config;

import java.lang.reflect.Method;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.task.ThreadPoolTaskSchedulerCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.MethodIntrospector;
import org.springframework.core.annotation.AnnotatedElementUtils;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.scheduling.annotation.Schedules;
import org.springframework.util.ClassUtils;

/**
 * Gives every {@code @Scheduled} job its own scheduler thread.
 *
 * <p>
 * All jobs share one scheduling pool, and audit partitioning on it is
 * authz-availability-critical: a missed partition fails audit inserts, which
 * rolls back allow transactions - a fail-closed outage. A pool smaller than the
 * job count lets slow sweeps delay the rest, and a fixed size has to be
 * remembered every time a job is added. The pool is therefore sized to the jobs
 * this context actually registers, with
 * {@code spring.task.scheduling.pool.size} as the floor.
 */
@Configuration(proxyBeanMethods = false)
public class SchedulingPoolConfiguration {

	@Bean
	ThreadPoolTaskSchedulerCustomizer schedulingPoolCoversEveryJob(ConfigurableListableBeanFactory beanFactory) {
		return scheduler -> scheduler.setPoolSize(Math.max(scheduler.getPoolSize(), scheduledJobCount(beanFactory)));
	}

	/**
	 * Counts the {@code @Scheduled} declarations of the beans defined in
	 * {@code beanFactory}, the way the scheduling post-processor finds them,
	 * without instantiating anything.
	 */
	static int scheduledJobCount(ConfigurableListableBeanFactory beanFactory) {
		int jobs = 0;
		for (String name : beanFactory.getBeanDefinitionNames()) {
			Class<?> type = beanFactory.getType(name, false);
			if (type == null) {
				continue;
			}
			Map<Method, Set<Scheduled>> scheduled = MethodIntrospector.selectMethods(ClassUtils.getUserClass(type),
					(MethodIntrospector.MetadataLookup<Set<Scheduled>>) method -> {
						Set<Scheduled> declared = AnnotatedElementUtils.getMergedRepeatableAnnotations(method,
								Scheduled.class, Schedules.class);
						return declared.isEmpty() ? null : declared;
					});
			for (Set<Scheduled> declared : scheduled.values()) {
				jobs += declared.size();
			}
		}
		return jobs;
	}
}
