package io.sessionlayer.controlplane.data;

import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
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
 * Refuses to start while a database password is one this repository publishes,
 * unless the deployment has said it is a development one with
 * {@code sessionlayer.ca.local.allow-dev-kek=true} - the same flag, and the
 * same posture, as the dev KEK.
 *
 * <p>
 * Published means a shipped default ({@value #DEV_RUNTIME_PASSWORD} for the
 * {@code cp_runtime} role, {@value #DEV_OWNER_PASSWORD} for the owner role) or
 * a deploy example's {@value #PLACEHOLDER_PREFIX}... placeholder left in place.
 * The comparison ignores case and surrounding white space: a Secret made with
 * {@code --from-file} ends in a newline, and Postgres would store that one-edit
 * variant of the published value as the password.
 *
 * <p>
 * Three properties carry a database password: the Flyway placeholder the first
 * migration sets the {@code cp_runtime} role's password from, the R2DBC
 * password the Control Plane logs in with, and the owner role's Flyway
 * password. The owner can disable the audit table's append-only trigger, so it
 * matters most. The two Flyway values are only read when Flyway is enabled.
 *
 * <p>
 * A bean-factory post-processor so it runs before any bean is created: the
 * placeholder is applied on the first migration only, so a check that ran after
 * Flyway would refuse to start only once the role already had the published
 * password.
 */
@Component
class DevDatabasePasswordGuard implements BeanFactoryPostProcessor, EnvironmentAware, PriorityOrdered {

	static final String DEV_RUNTIME_PASSWORD = "cp_runtime";
	static final String DEV_OWNER_PASSWORD = "sessionlayer";
	static final String PLACEHOLDER_PREFIX = "REPLACE-ME";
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
		Set<String> offending = new LinkedHashSet<>();
		if (binder.bind("spring.flyway.enabled", Boolean.class).orElse(true)) {
			// Bound the way Flyway binds it: as an environment variable the map key
			// arrives lower-cased, and Flyway matches placeholders case-insensitively.
			Map<String, String> placeholders = binder
					.bind("spring.flyway.placeholders", Bindable.mapOf(String.class, String.class)).orElse(Map.of());
			placeholders.forEach((name, value) -> {
				if (name.equalsIgnoreCase(PLACEHOLDER) && isPublished(value)) {
					offending.add("spring.flyway.placeholders." + PLACEHOLDER);
				}
			});
			if (isPublished(binder.bind("spring.flyway.password", String.class).orElse(null))) {
				offending.add("spring.flyway.password");
			}
		}
		if (isPublished(binder.bind("spring.r2dbc.password", String.class).orElse(null))) {
			offending.add("spring.r2dbc.password");
		}
		if (!offending.isEmpty()) {
			throw new InsecureDatabasePasswordException(
					"refusing to start: " + String.join(" and ", offending) + (offending.size() == 1 ? " is" : " are")
							+ " a database password published in this project (a shipped default or a deploy example's "
							+ PLACEHOLDER_PREFIX + " placeholder), and " + ALLOW_DEV_FLAG + " is not set.");
		}
	}

	static boolean isPublished(String password) {
		if (password == null) {
			return false;
		}
		String value = password.strip();
		return value.equalsIgnoreCase(DEV_RUNTIME_PASSWORD) || value.equalsIgnoreCase(DEV_OWNER_PASSWORD)
				|| value.regionMatches(true, 0, PLACEHOLDER_PREFIX, 0, PLACEHOLDER_PREFIX.length());
	}
}
