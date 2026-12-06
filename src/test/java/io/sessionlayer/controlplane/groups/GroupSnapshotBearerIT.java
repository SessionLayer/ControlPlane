package io.sessionlayer.controlplane.groups;

import static org.assertj.core.api.Assertions.assertThat;

import io.micrometer.core.instrument.MeterRegistry;
import io.sessionlayer.controlplane.authz.GroupMembership;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.AbstractConfigApiIT;
import io.sessionlayer.controlplane.support.StubIdp;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * The Dashboard's sign-in reaches the Control Plane only as a REST bearer, so a
 * validated IdP bearer is a group capture point: real HTTP, real security
 * chain, a token signed by a stub IdP.
 */
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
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
		// This class needs its own context (its stub IdP's issuer is unique), and
		// the test databases are shared: keep its pool small and close it after
		// the class (@DirtiesContext) so the other contexts keep their connections.
		registry.add("spring.r2dbc.pool.initial-size", () -> "1");
		registry.add("spring.r2dbc.pool.max-size", () -> "4");
		registry.add("sessionlayer.oidc.issuer", IDP::issuer);
		registry.add("sessionlayer.oidc.client-id", () -> CLIENT_ID);
		registry.add("sessionlayer.oidc.redirect-uri", () -> "http://cp.example/v1/auth/callback");
	}

	@Autowired
	private GroupSnapshotService snapshots;
	@Autowired
	private DatabaseClient db;
	@Autowired
	private MeterRegistry meters;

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
	void aCapturedBearerIsListedToAnRbacReaderOnly() {
		String identity = "dash-listed-" + UUID.randomUUID() + "@corp.example";
		String token = IDP.idToken("sub-" + identity, identity, List.of("sre", "oncall"), CLIENT_ID,
				Instant.now().minusSeconds(30), Instant.now().plusSeconds(600));

		// The signed-in user holds no platform role, so cannot read even the entry
		// this very request captures.
		client.get().uri("/v1/group-snapshots?identity=" + identity).header("Authorization", "Bearer " + token)
				.exchange().expectStatus().isForbidden();

		String reader = tokenWith("svc-gs-bearer-" + UUID.randomUUID(), PlatformPermissions.RBAC_READ);
		client.get().uri("/v1/group-snapshots?identity=" + identity).header("Authorization", "Bearer " + reader)
				.exchange().expectStatus().isOk().expectBody().jsonPath("$.items.length()").isEqualTo(1)
				.jsonPath("$.items[0].identity").isEqualTo(identity).jsonPath("$.items[0].groups.length()").isEqualTo(2)
				.jsonPath("$.items[0].groups[0]").isEqualTo("oncall").jsonPath("$.items[0].groups[1]").isEqualTo("sre")
				.jsonPath("$.items[0].source").isEqualTo("rest_bearer").jsonPath("$.items[0].state").isEqualTo("fresh")
				.jsonPath("$.nextCursor").doesNotExist();
	}

	@Test
	void aNewerBearerWithoutTheGroupsClaimCannotShedAGroup() {
		String identity = "dash-scoped-" + UUID.randomUUID() + "@corp.example";
		String withGroups = IDP.idToken("sub-" + identity, identity, List.of("contractors"), CLIENT_ID,
				Instant.now().minusSeconds(120), Instant.now().plusSeconds(600));
		client.get().uri("/v1/locks").header("Authorization", "Bearer " + withGroups).exchange().expectStatus()
				.isForbidden();

		// The same user mints a later token with the groups scope left out, and
		// presents it twice.
		String withoutClaim = IDP.idToken("sub-" + identity, identity, null, CLIENT_ID, Instant.now(),
				Instant.now().plusSeconds(600));
		double noClaimBefore = noClaimCount();
		for (int i = 0; i < 2; i++) {
			client.get().uri("/v1/locks").header("Authorization", "Bearer " + withoutClaim).exchange().expectStatus()
					.isForbidden();
		}
		assertThat(noClaimCount() - noClaimBefore).as("counted once per token").isEqualTo(1.0);

		assertThat(snapshots.membership(identity, Instant.now()).block().restrictiveGroups())
				.containsExactly("contractors");
		assertThat(captures(identity)).isEqualTo(1L);
	}

	@Test
	void aStringGroupsClaimIsOneGroup() {
		String identity = "dash-string-" + UUID.randomUUID() + "@corp.example";
		String token = IDP.idToken("sub-" + identity, identity, "Domain Admins", CLIENT_ID,
				Instant.now().minusSeconds(30), Instant.now().plusSeconds(600));
		client.get().uri("/v1/locks").header("Authorization", "Bearer " + token).exchange().expectStatus()
				.isForbidden();
		assertThat(snapshots.membership(identity, Instant.now()).block().restrictiveGroups())
				.containsExactly("Domain Admins");
	}

	@Test
	void aMalformedGroupsClaimInvalidatesTheSnapshot() {
		String identity = "dash-malformed-" + UUID.randomUUID() + "@corp.example";
		String good = IDP.idToken("sub-" + identity, identity, List.of("sre"), CLIENT_ID,
				Instant.now().minusSeconds(120), Instant.now().plusSeconds(600));
		client.get().uri("/v1/locks").header("Authorization", "Bearer " + good).exchange().expectStatus().isForbidden();
		assertThat(snapshots.membership(identity, Instant.now()).block().status())
				.isEqualTo(GroupMembership.Status.FRESH);

		String malformed = IDP.idToken("sub-" + identity, identity, Map.of("sre", true), CLIENT_ID, Instant.now(),
				Instant.now().plusSeconds(600));
		double failedBefore = captureFailedCount("groups_claim_malformed");
		client.get().uri("/v1/locks").header("Authorization", "Bearer " + malformed).exchange().expectStatus()
				.isForbidden();

		GroupMembership membership = snapshots.membership(identity, Instant.now()).block();
		assertThat(membership.status()).isEqualTo(GroupMembership.Status.STALE);
		assertThat(membership.allowGroups()).isEmpty();
		assertThat(captureFailedCount("groups_claim_malformed") - failedBefore).isEqualTo(1.0);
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

	private double noClaimCount() {
		var counter = meters.find("sessionlayer.groups.snapshot.no_claim").tag("source", "rest_bearer").counter();
		return counter == null ? 0 : counter.count();
	}

	private double captureFailedCount(String reason) {
		var counter = meters.find("sessionlayer.groups.snapshot.capture_failed").tag("source", "rest_bearer")
				.tag("reason", reason).counter();
		return counter == null ? 0 : counter.count();
	}

	private Long captures(String identity) {
		return db
				.sql("SELECT count(*) AS c FROM runtime.audit_event WHERE action = 'groups.snapshot.capture' "
						+ "AND subject = :identity")
				.bind("identity", identity).map(row -> row.get("c", Long.class)).one().block();
	}
}
