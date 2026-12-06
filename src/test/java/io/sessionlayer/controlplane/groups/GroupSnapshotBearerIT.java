package io.sessionlayer.controlplane.groups;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.authz.GroupMembership;
import io.sessionlayer.controlplane.support.AbstractConfigApiIT;
import io.sessionlayer.controlplane.support.StubIdp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * The Dashboard's sign-in reaches the Control Plane only as a REST bearer, so a
 * validated IdP bearer is a group capture point: real HTTP, real security
 * chain, a token signed by a stub IdP.
 */
class GroupSnapshotBearerIT extends AbstractConfigApiIT {

	private static final String CLIENT_ID = "sessionlayer-cp";

	private static final StubIdp IDP;
	static {
		try {
			IDP = new StubIdp(CLIENT_ID);
		} catch (Exception e) {
			throw new ExceptionInInitializerError(e);
		}
	}

	@DynamicPropertySource
	static void oidc(DynamicPropertyRegistry registry) {
		registry.add("sessionlayer.oidc.enabled", () -> "true");
		registry.add("sessionlayer.oidc.issuer", IDP::issuer);
		registry.add("sessionlayer.oidc.client-id", () -> CLIENT_ID);
		registry.add("sessionlayer.oidc.redirect-uri", () -> "http://cp.example/v1/auth/callback");
	}

	@Autowired
	private GroupSnapshotService snapshots;
	@Autowired
	private DatabaseClient db;

	@Test
	void aValidatedBearerCapturesItsGroupsOnceAndAudits() {
		String identity = "dash-" + UUID.randomUUID() + "@corp.example";
		Instant issuedAt = Instant.now().minusSeconds(30);
		String token = IDP.idToken("sub-" + identity, identity, List.of("sre", "oncall"), CLIENT_ID, issuedAt,
				Instant.now().plusSeconds(600));

		// Any authenticated route will do: the capture happens during authentication,
		// whatever the caller may then do.
		for (int i = 0; i < 3; i++) {
			client.get().uri("/v1/locks").header("Authorization", "Bearer " + token).exchange().expectStatus()
					.isForbidden();
		}

		GroupMembership membership = snapshots.membership(identity, Instant.now()).block();
		assertThat(membership.status()).isEqualTo(GroupMembership.Status.FRESH);
		assertThat(membership.restrictiveGroups()).containsExactlyInAnyOrder("sre", "oncall");
		assertThat(membership.source()).isEqualTo("rest_bearer");
		// The assertion time is the token's iat, not the time the CP saw it.
		assertThat(membership.assertedAt()).isEqualTo(issuedAt.truncatedTo(ChronoUnit.SECONDS));
		assertThat(captures(identity)).as("the same token re-presented is one capture").isEqualTo(1L);
	}

	@Test
	void aNewerBearerWithoutTheGroupsClaimCannotShedAGroup() {
		String identity = "dash-scoped-" + UUID.randomUUID() + "@corp.example";
		String withGroups = IDP.idToken("sub-" + identity, identity, List.of("contractors"), CLIENT_ID,
				Instant.now().minusSeconds(120), Instant.now().plusSeconds(600));
		client.get().uri("/v1/locks").header("Authorization", "Bearer " + withGroups).exchange().expectStatus()
				.isForbidden();

		// The same user mints a later token with the groups scope left out.
		String withoutClaim = IDP.idToken("sub-" + identity, identity, null, CLIENT_ID, Instant.now(),
				Instant.now().plusSeconds(600));
		client.get().uri("/v1/locks").header("Authorization", "Bearer " + withoutClaim).exchange().expectStatus()
				.isForbidden();

		assertThat(snapshots.membership(identity, Instant.now()).block().restrictiveGroups())
				.containsExactly("contractors");
		assertThat(captures(identity)).isEqualTo(1L);
	}

	@Test
	void anOldBearerIsCapturedButAlreadyStale() {
		String identity = "dash-old-" + UUID.randomUUID() + "@corp.example";
		String token = IDP.idToken("sub-" + identity, identity, List.of("sre"), CLIENT_ID,
				Instant.now().minus(Duration.ofHours(13)), Instant.now().plusSeconds(600));

		client.get().uri("/v1/locks").header("Authorization", "Bearer " + token).exchange().expectStatus()
				.isForbidden();

		GroupMembership membership = snapshots.membership(identity, Instant.now()).block();
		assertThat(membership.status()).isEqualTo(GroupMembership.Status.STALE);
		assertThat(membership.allowGroups()).isEmpty();
		String staleOnCapture = db
				.sql("SELECT detail->>'stale_on_capture' AS s FROM runtime.audit_event "
						+ "WHERE action = 'groups.snapshot.capture' AND subject = :identity")
				.bind("identity", identity).map(row -> row.get("s", String.class)).one().block();
		assertThat(staleOnCapture).isEqualTo("true");
	}

	@Test
	void aBearerTheIdpDidNotSignCapturesNothing() {
		String identity = "dash-forged-" + UUID.randomUUID() + "@corp.example";
		StubIdp impostor;
		try {
			impostor = new StubIdp(CLIENT_ID);
		} catch (Exception e) {
			throw new IllegalStateException(e);
		}
		try {
			String forged = impostor.idToken("sub-x", identity, List.of("admins"), CLIENT_ID, Instant.now(),
					Instant.now().plusSeconds(600));
			client.get().uri("/v1/locks").header("Authorization", "Bearer " + forged).exchange().expectStatus()
					.isUnauthorized();
		} finally {
			impostor.close();
		}
		assertThat(snapshots.membership(identity, Instant.now()).block().status())
				.isEqualTo(GroupMembership.Status.MISSING);
	}

	private Long captures(String identity) {
		return db
				.sql("SELECT count(*) AS c FROM runtime.audit_event WHERE action = 'groups.snapshot.capture' "
						+ "AND subject = :identity")
				.bind("identity", identity).map(row -> row.get("c", Long.class)).one().block();
	}
}
