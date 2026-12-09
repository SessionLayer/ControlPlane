package io.sessionlayer.controlplane.bootstrap;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.data.config.OperatorSettings;
import io.sessionlayer.controlplane.data.config.OperatorSettingsRepository;
import io.sessionlayer.controlplane.data.config.PlatformRole;
import io.sessionlayer.controlplane.data.config.PlatformRoleRepository;
import io.sessionlayer.controlplane.data.config.RoleBindingRepository;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.TestImages;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * FR-BOOT-2, the configured-subject path: a Control Plane that first boots
 * against an empty database with {@code sessionlayer.bootstrap.admin-subject}
 * set binds that subject to the platform-admin role, audits it, completes
 * bootstrap and never arms a printed credential. A database of its own, so the
 * boot is a genuine first one; the context is closed with the class, since
 * nothing else can reuse a context whose database is gone.
 */
@Testcontainers
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.NONE, properties = {
		"sessionlayer.bootstrap.admin-subject=" + BootstrapConfigSubjectIT.ADMIN_GROUP,
		"sessionlayer.bootstrap.admin-subject-kind=group", "sessionlayer.coldstart.enabled=false",
		"sessionlayer.mtls.server.enabled=false", "sessionlayer.ca.local.allow-dev-kek=true"})
class BootstrapConfigSubjectIT {

	static final String ADMIN_GROUP = "sre-oncall";

	@Container
	static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(TestImages.postgres())
			.withDatabaseName("sessionlayer").withUsername("sessionlayer").withPassword("sessionlayer");

	@DynamicPropertySource
	static void dataSources(DynamicPropertyRegistry registry) {
		registry.add("spring.r2dbc.url", () -> String.format("r2dbc:postgresql://%s:%d/%s", POSTGRES.getHost(),
				POSTGRES.getMappedPort(PostgreSQLContainer.POSTGRESQL_PORT), POSTGRES.getDatabaseName()));
		registry.add("spring.r2dbc.username", () -> "cp_runtime");
		registry.add("spring.r2dbc.password", () -> "cp_runtime");
		registry.add("spring.flyway.url", POSTGRES::getJdbcUrl);
		registry.add("spring.flyway.user", POSTGRES::getUsername);
		registry.add("spring.flyway.password", POSTGRES::getPassword);
		registry.add("spring.flyway.placeholders.cpRuntimePassword", () -> "cp_runtime");
	}

	@Autowired
	private OperatorSettingsRepository settings;
	@Autowired
	private PlatformRoleRepository roles;
	@Autowired
	private RoleBindingRepository bindings;
	@Autowired
	private AuditEventRepository auditEvents;

	@Test
	void theFirstBootBindsTheConfiguredSubjectAndCompletesBootstrap() {
		PlatformRole admin = roles.findByName("platform-admin").block();
		assertThat(admin).isNotNull();
		assertThat(admin.permissions()).containsExactlyInAnyOrderElementsOf(PlatformPermissions.ALL);
		assertThat(bindings.findByRoleId(admin.id()).collectList().block()).singleElement().satisfies(binding -> {
			assertThat(binding.subject()).isEqualTo(ADMIN_GROUP);
			assertThat(binding.subjectKind()).isEqualTo("group");
		});

		OperatorSettings completed = settings.findSingleton().block();
		assertThat(completed.bootstrapCompleted()).isTrue();
		assertThat(completed.bootstrapCredentialHash()).as("no printed credential is armed").isNull();

		assertThat(auditEvents.findByActor(ADMIN_GROUP).collectList().block()).singleElement().satisfies(event -> {
			assertThat(event.action()).isEqualTo("bootstrap.provision");
			assertThat(event.outcome()).isEqualTo("success");
			assertThat(event.detail().get("via").asString()).isEqualTo("config_named_subject");
			assertThat(event.detail().get("subject_kind").asString()).isEqualTo("group");
		});
	}
}
