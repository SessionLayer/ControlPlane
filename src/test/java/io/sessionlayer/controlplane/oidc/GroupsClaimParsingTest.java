package io.sessionlayer.controlplane.oidc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import io.sessionlayer.controlplane.authz.GroupMembership;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.authz.Selectors;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * One reading of the groups claim for platform RBAC and every snapshot capture:
 * a string is one group, and anything that is not a string or an array of
 * strings asserts nothing usable.
 */
class GroupsClaimParsingTest {

	private static final IdTokenValidator VALIDATOR = validator();

	@Test
	void aStringClaimIsOneGroupAndIsNeverSplit() {
		GroupsClaim claim = VALIDATOR.groupsClaim(token("Domain Admins").getClaims());
		assertThat(claim.state()).isEqualTo(GroupsClaim.State.ASSERTED);
		assertThat(claim.groups()).containsExactly("Domain Admins");

		GroupMembership membership = new GroupMembership(GroupMembership.Status.FRESH, Set.copyOf(claim.groups()),
				Instant.now(), "rest_bearer", false);
		assertThat(Selectors.restrictiveSubjectMatches(groups("Domain Admins"), "mallory@corp.example", membership,
				IdentityMatching.EMAIL)).isTrue();
		assertThat(Selectors.allowSubjectMatches(groups("Admins"), "mallory@corp.example", membership,
				IdentityMatching.EMAIL)).isFalse();

		assertThat(VALIDATOR.groupsClaim(token("CN=contractors,OU=Groups,DC=corp").getClaims()).groups())
				.containsExactly("CN=contractors,OU=Groups,DC=corp");
	}

	@Test
	void anArrayOfStringsIsAssertedAsIs() {
		GroupsClaim claim = VALIDATOR.groupsClaim(token(List.of("a", "b")).getClaims());
		assertThat(claim.state()).isEqualTo(GroupsClaim.State.ASSERTED);
		assertThat(claim.groups()).containsExactly("a", "b");
		assertThat(VALIDATOR.groupsClaim(token(List.of()).getClaims()).state()).isEqualTo(GroupsClaim.State.ASSERTED);
	}

	@Test
	void aClaimThatIsNotAStringOrAnArrayOfStringsIsMalformed() {
		assertThat(VALIDATOR.groupsClaim(token(Map.of("contractors", true)).getClaims()).state())
				.isEqualTo(GroupsClaim.State.MALFORMED);
		assertThat(VALIDATOR.groupsClaim(token(List.of(Map.of("name", "contractors"))).getClaims()).state())
				.isEqualTo(GroupsClaim.State.MALFORMED);
		assertThat(VALIDATOR.groupsClaim(token(Arrays.asList("staff", 7)).getClaims()).state())
				.isEqualTo(GroupsClaim.State.MALFORMED);
		assertThat(VALIDATOR.groupsClaim(token(42).getClaims()).state()).isEqualTo(GroupsClaim.State.MALFORMED);
	}

	@Test
	void noClaimIsAbsentAndPlatformRbacSeesNoGroups() {
		Jwt withoutClaim = Jwt.withTokenValue("t").header("alg", "RS256").claim("sub", "sub-1")
				.claim("email", "mallory@corp.example").claim("email_verified", true).issuedAt(Instant.now())
				.expiresAt(Instant.now().plusSeconds(300)).build();
		assertThat(VALIDATOR.groupsClaim(withoutClaim.getClaims()).state()).isEqualTo(GroupsClaim.State.ABSENT);
		assertThat(VALIDATOR.resolve(withoutClaim).groups()).isEmpty();
		// Platform RBAC reads the same parse: a malformed claim grants no group role.
		assertThat(VALIDATOR.resolve(token(Map.of("admins", true))).groups()).isEmpty();
		assertThat(VALIDATOR.resolve(token("Domain Admins")).groups()).containsExactly("Domain Admins");
	}

	private static IdTokenValidator validator() {
		OidcProperties properties = new OidcProperties();
		properties.setGroupsClaim("groups");
		properties.setIdentityClaim("email");
		return new IdTokenValidator(mock(IdpJwtDecoder.class), properties);
	}

	private static Jwt token(Object groupsClaim) {
		return Jwt.withTokenValue("t").header("alg", "RS256").claim("sub", "sub-1")
				.claim("email", "mallory@corp.example").claim("email_verified", true).claim("groups", groupsClaim)
				.issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(300)).build();
	}

	private static ObjectNode groups(String... names) {
		ObjectNode selector = JsonNodeFactory.instance.objectNode();
		var array = selector.putArray("groups");
		for (String name : names) {
			array.add(name);
		}
		return selector;
	}
}
