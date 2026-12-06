package io.sessionlayer.controlplane.authz;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.data.config.OperatorSettings;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Bindable;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource;
import org.springframework.boot.convert.ApplicationConversionService;

class SessionLimitExampleConfigTest {

	private static final Pattern EXAMPLE_LINE = Pattern
			.compile("^#\\s*(sessionlayer\\.session-limits\\.[A-Za-z0-9.\\-]+)=(\\S+)\\s*$");

	@Test
	void theDeployExampleValuesBindToTheRealProperties() {
		Map<String, String> example = commentedExamples(Path.of("deploy/session-limits-example.properties"));
		assertThat(example).containsOnlyKeys("sessionlayer.session-limits.default-max-concurrent",
				"sessionlayer.session-limits.default-max-session-seconds",
				"sessionlayer.session-limits.default-idle-timeout-seconds");

		// The example shows the values a fresh install already stores, so it can
		// never drift from what an operator gets without it.
		SessionLimitProperties bound = bind(example);
		assertThat(bound.getDefaultMaxConcurrent()).isEqualTo(OperatorSettings.DEFAULT_MAX_CONCURRENT_SESSIONS)
				.isEqualTo(10);
		assertThat(bound.getDefaultMaxSessionSeconds()).isEqualTo(OperatorSettings.DEFAULT_MAX_SESSION_SECONDS)
				.isEqualTo(28800);
		assertThat(bound.getDefaultIdleTimeoutSeconds()).isEqualTo(OperatorSettings.DEFAULT_IDLE_TIMEOUT_SECONDS)
				.isEqualTo(900);
	}

	@Test
	void theApplicationPropertiesExampleBlockBindsAndParses() {
		Map<String, String> example = commentedExamples(Path.of("src/main/resources/application.properties"));
		assertThat(example).containsKeys("sessionlayer.session-limits.default-max-concurrent",
				"sessionlayer.session-limits.lease-extension", "sessionlayer.session-limits.reaper.interval",
				"sessionlayer.session-limits.reaper.grace");

		example.forEach((key, value) -> {
			if (value.startsWith("PT")) {
				assertThat(Duration.parse(value)).isPositive();
			}
		});

		SessionLimitProperties bound = bind(example);
		assertThat(bound.getDefaultMaxConcurrent()).isEqualTo(OperatorSettings.DEFAULT_MAX_CONCURRENT_SESSIONS);
		assertThat(bound.getDefaultMaxSessionSeconds()).isEqualTo(OperatorSettings.DEFAULT_MAX_SESSION_SECONDS);
		assertThat(bound.getDefaultIdleTimeoutSeconds()).isEqualTo(OperatorSettings.DEFAULT_IDLE_TIMEOUT_SECONDS);
		assertThat(bound.getLeaseExtension()).isEqualTo(Duration.ofMinutes(15));
		// The commented grace is the effective default: the code floors it at, and
		// defaults it to, the lease-extension window.
		SessionLimitProperties defaults = new SessionLimitProperties();
		defaults.applyFloors();
		assertThat(bound.getReaper().getGrace()).isEqualTo(defaults.getReaper().getGrace())
				.isEqualTo(Duration.ofMinutes(15));
	}

	private static SessionLimitProperties bind(Map<String, String> properties) {
		Binder binder = new Binder(List.of(new MapConfigurationPropertySource(properties)), null,
				ApplicationConversionService.getSharedInstance());
		return binder.bind("sessionlayer.session-limits", Bindable.of(SessionLimitProperties.class)).get();
	}

	private static Map<String, String> commentedExamples(Path file) {
		Map<String, String> pairs = new LinkedHashMap<>();
		try {
			for (String line : Files.readAllLines(file)) {
				Matcher matcher = EXAMPLE_LINE.matcher(line);
				if (matcher.matches()) {
					pairs.put(matcher.group(1), matcher.group(2));
				}
			}
		} catch (IOException e) {
			throw new AssertionError("cannot read " + file, e);
		}
		assertThat(pairs).as("commented sessionlayer.session-limits example lines in " + file).isNotEmpty();
		return pairs;
	}
}
