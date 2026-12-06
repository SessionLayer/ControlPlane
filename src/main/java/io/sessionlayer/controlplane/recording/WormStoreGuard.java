package io.sessionlayer.controlplane.recording;

import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.context.EnvironmentAware;
import org.springframework.core.Ordered;
import org.springframework.core.PriorityOrdered;
import org.springframework.core.env.ConfigurableEnvironment;
import org.springframework.core.env.Environment;
import org.springframework.core.env.MapPropertySource;
import org.springframework.stereotype.Component;

/**
 * The WORM recording store has no default outside development.
 *
 * <p>
 * With {@code sessionlayer.ca.local.allow-dev-kek=true} - the same flag, and
 * the same posture, as the dev KEK and the dev database passwords - an unset
 * endpoint and unset credentials fall back to the development SeaweedFS
 * ({@value #DEV_ENDPOINT}) and its published credential, as the dev compose,
 * the quickstart and the tests expect. Without it, the Control Plane refuses to
 * start when the endpoint is unset, or when either credential is the published
 * development secret or a deploy example's {@value #PLACEHOLDER_PREFIX}...
 * placeholder. An unset access key and secret key stay unset: the store then
 * uses the AWS default credential chain (an IAM role).
 *
 * <p>
 * A bean-factory post-processor so it decides before anything binds or dials
 * the store, ordered after the database-password guard so that refusal, which
 * protects the audit trail, is reported first.
 */
@Component
class WormStoreGuard implements BeanFactoryPostProcessor, EnvironmentAware, PriorityOrdered {

	static final String ENDPOINT = "sessionlayer.recording.worm.endpoint";
	static final String ACCESS_KEY = "sessionlayer.recording.worm.access-key";
	static final String SECRET_KEY = "sessionlayer.recording.worm.secret-key";
	static final String ALLOW_DEV_FLAG = "sessionlayer.ca.local.allow-dev-kek";

	/**
	 * The development SeaweedFS's S3 API (the workspace compose and the
	 * quickstart).
	 */
	static final String DEV_ENDPOINT = "http://localhost:8333";
	static final String DEV_ACCESS_KEY = "sessionlayer";
	static final String DEV_SECRET_KEY = "sessionlayer-dev-secret";
	static final String PLACEHOLDER_PREFIX = "REPLACE-ME";

	static final String DEV_DEFAULTS_SOURCE = "sessionlayerDevelopmentObjectStore";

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
		return Ordered.HIGHEST_PRECEDENCE + 10;
	}

	static void check(Environment environment) {
		Binder binder = Binder.get(environment);
		if (binder.bind(ALLOW_DEV_FLAG, Boolean.class).orElse(false)) {
			applyDevelopmentDefaults(environment);
			return;
		}
		Set<String> problems = new LinkedHashSet<>();
		String endpoint = binder.bind(ENDPOINT, String.class).orElse(null);
		if (endpoint == null || endpoint.isBlank()) {
			problems.add(ENDPOINT + " is not set");
		}
		for (String key : new String[]{ACCESS_KEY, SECRET_KEY}) {
			if (isPublished(binder.bind(key, String.class).orElse(null))) {
				problems.add(key + " is a credential published in this project");
			}
		}
		if (!problems.isEmpty()) {
			throw new WormStoreNotConfiguredException("refusing to start: " + String.join(", and ", problems)
					+ "; the recording store has no default outside development, and " + ALLOW_DEV_FLAG
					+ " is not set.");
		}
	}

	// Lowest precedence, so anything an operator or a test sets still wins.
	private static void applyDevelopmentDefaults(Environment environment) {
		if (!(environment instanceof ConfigurableEnvironment configurable)
				|| configurable.getPropertySources().contains(DEV_DEFAULTS_SOURCE)) {
			return;
		}
		Map<String, Object> defaults = new LinkedHashMap<>();
		defaults.put(ENDPOINT, DEV_ENDPOINT);
		defaults.put(ACCESS_KEY, DEV_ACCESS_KEY);
		defaults.put(SECRET_KEY, DEV_SECRET_KEY);
		configurable.getPropertySources().addLast(new MapPropertySource(DEV_DEFAULTS_SOURCE, defaults));
	}

	static boolean isPublished(String credential) {
		if (credential == null) {
			return false;
		}
		String value = credential.strip();
		return value.equalsIgnoreCase(DEV_SECRET_KEY)
				|| value.regionMatches(true, 0, PLACEHOLDER_PREFIX, 0, PLACEHOLDER_PREFIX.length());
	}
}
