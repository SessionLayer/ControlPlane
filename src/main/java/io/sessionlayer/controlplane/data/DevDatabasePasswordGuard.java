package io.sessionlayer.controlplane.data;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.EnvironmentAware;
import org.springframework.core.Ordered;
import org.springframework.core.PriorityOrdered;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

/**
 * Refuses to start while the runtime role's password is the development value
 * this project ships ({@value #DEV_PASSWORD}), unless the deployment has said
 * it is a development one with {@code sessionlayer.ca.local.allow-dev-kek=true}
 * - the same flag, and the same posture, as the dev KEK.
 *
 * <p>
 * Two properties carry that password: the Flyway placeholder the first
 * migration sets the {@code cp_runtime} role's password from, and the R2DBC
 * password the Control Plane logs in with. Either one at the development value
 * is a production database with a published password.
 *
 * <p>
 * A bean-factory post-processor so it runs before any bean is created: the
 * placeholder is applied on the first migration only, so a check that ran after
 * Flyway would refuse to start only once the role already had the published
 * password.
 */
@Component
class DevDatabasePasswordGuard implements BeanFactoryPostProcessor, EnvironmentAware, PriorityOrdered {

	static final String DEV_PASSWORD = "cp_runtime";
	static final String ALLOW_DEV_FLAG = "sessionlayer.ca.local.allow-dev-kek";
	static final String PLACEHOLDER = "cpRuntimePassword";

	private Environment environment;

	@Override
	public void setEnvironment(Environment environment) {
		this.environment = environment;
	}

	@Override
	public void postProcessBeanFactory(ConfigurableListableBeanFactory beanFactory) {
		check(environment);
	}

	@Override
	public int getOrder() {
		return Ordered.HIGHEST_PRECEDENCE;
	}

	static void check(Environment environment) {
		Binder binder = Binder.get(environment);
		if (binder.bind(ALLOW_DEV_FLAG, Boolean.class).orElse(false)) {
			return;
		}
		List<String> offending = new ArrayList<>();
		// Bound the way Flyway binds it: as an environment variable the map key
		// arrives lower-cased, and Flyway matches placeholders case-insensitively.
		if (binder.bind("spring.flyway.enabled", Boolean.class).orElse(true)) {
			Map<String, String> placeholders = binder
					.bind("spring.flyway.placeholders", Bindable.mapOf(String.class, String.class)).orElse(Map.of());
			placeholders.forEach((name, value) -> {
				if (name.equalsIgnoreCase(PLACEHOLDER) && DEV_PASSWORD.equals(value)) {
					offending.add("spring.flyway.placeholders." + PLACEHOLDER);
				}
			});
		}
		if (DEV_PASSWORD.equals(binder.bind("spring.r2dbc.password", String.class).orElse(null))) {
			offending.add("spring.r2dbc.password");
		}
		if (!offending.isEmpty()) {
			throw new InsecureDatabasePasswordException("refusing to start: " + String.join(" and ", offending)
					+ (offending.size() == 1 ? " is" : " are") + " the development password '" + DEV_PASSWORD
					+ "' of the cp_runtime database role, and " + ALLOW_DEV_FLAG + " is not set.");
		}
	}
}
