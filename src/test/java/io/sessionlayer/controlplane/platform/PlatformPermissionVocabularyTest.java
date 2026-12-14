package io.sessionlayer.controlplane.platform;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.api.model.PlatformPermission;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The permission vocabulary is closed and copied. Two copies are
 * machine-readable: PlatformPermissions#ALL, which the server enforces against,
 * and the PlatformPermission enum in the vendored OpenAPI spec, which is what a
 * role-write request may name, so a permission missing there cannot be granted
 * however correctly the server enforces it. The SQL
 * platform_role_permissions_check copy is guarded by MigrationIntegrityIT.
 * <p>
 * Not a cross-repo drift checker: the enum here is generated from the vendored
 * spec, so both sides come from the same build.
 */
class PlatformPermissionVocabularyTest {

	@Test
	void theApiVocabularyIsExactlyTheEnforcedOne() {
		List<String> published = Arrays.stream(PlatformPermission.values()).map(PlatformPermission::getValue).sorted()
				.toList();
		List<String> enforced = PlatformPermissions.ALL.stream().sorted().toList();

		assertThat(published).containsExactlyElementsOf(enforced);
	}
}
