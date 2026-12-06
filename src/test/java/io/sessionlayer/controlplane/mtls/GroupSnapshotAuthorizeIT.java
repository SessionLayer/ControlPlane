package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;

import com.google.protobuf.ByteString;
import io.grpc.ManagedChannel;
import io.grpc.stub.StreamObserver;
import io.netty.handler.ssl.SslContext;
import io.sessionlayer.controlplane.breakglass.BreakglassCredentialService;
import io.sessionlayer.controlplane.ca.CaSignerService;
import io.sessionlayer.controlplane.ca.CertificateRequest;
import io.sessionlayer.controlplane.ca.OpenSshCertificate;
import io.sessionlayer.controlplane.ca.SshCertSigner;
import io.sessionlayer.controlplane.ca.cert.CertType;
import io.sessionlayer.controlplane.ca.cert.CertificateParameters;
import io.sessionlayer.controlplane.data.config.DpRule;
import io.sessionlayer.controlplane.data.config.DpRuleRepository;
import io.sessionlayer.controlplane.data.config.ServiceAccount;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.data.config.SessionLimitPolicy;
import io.sessionlayer.controlplane.data.config.SessionLimitPolicyRepository;
import io.sessionlayer.controlplane.data.runtime.AccessLock;
import io.sessionlayer.controlplane.data.runtime.AccessLockRepository;
import io.sessionlayer.controlplane.data.runtime.DeviceFlow;
import io.sessionlayer.controlplane.data.runtime.Node;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.device.DeviceFlowService;
import io.sessionlayer.controlplane.groups.GroupSnapshotService;
import io.sessionlayer.controlplane.grpc.LockFeedHub;
import io.sessionlayer.controlplane.grpc.v1.AuthorizationGrpc;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeRequest;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeResponse;
import io.sessionlayer.controlplane.grpc.v1.BeginDeviceFlowRequest;
import io.sessionlayer.controlplane.grpc.v1.BeginDeviceFlowResponse;
import io.sessionlayer.controlplane.grpc.v1.Decision;
import io.sessionlayer.controlplane.grpc.v1.DecisionContext;
import io.sessionlayer.controlplane.grpc.v1.DeviceFlowStatus;
import io.sessionlayer.controlplane.grpc.v1.Lock;
import io.sessionlayer.controlplane.grpc.v1.LockEvent;
import io.sessionlayer.controlplane.grpc.v1.LockFeedGrpc;
import io.sessionlayer.controlplane.grpc.v1.OuterLegAuthGrpc;
import io.sessionlayer.controlplane.grpc.v1.PollDeviceFlowRequest;
import io.sessionlayer.controlplane.grpc.v1.PollDeviceFlowResponse;
import io.sessionlayer.controlplane.grpc.v1.ResolveBreakglassCodeRequest;
import io.sessionlayer.controlplane.grpc.v1.ResolveUserCertRequest;
import io.sessionlayer.controlplane.grpc.v1.ResolvedIdentity;
import io.sessionlayer.controlplane.grpc.v1.StreamLocksRequest;
import io.sessionlayer.controlplane.oidc.OidcRpService;
import io.sessionlayer.controlplane.support.StubIdp;
import java.net.URI;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.Predicate;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.web.util.UriComponentsBuilder;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * IdP groups on real SSH logins: OuterLegAuth resolves the identity, Authorize
 * decides, and nothing carries a group list in. Membership comes only from the
 * CP's snapshot, captured at the OIDC sign-ins the CP sees.
 *
 * <p>
 * Every group-targeted rule, policy and lock this class creates is scoped to
 * its own node labels where it can be, and removed after each test where it
 * cannot: under the deny stale policy a leftover group lock or limit would
 * apply to every identity other ITs in this database authorize without a
 * snapshot.
 */
class GroupSnapshotAuthorizeIT extends AbstractMtlsIT {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
	private static final String CLIENT_ID = "sessionlayer-cp";
	private static final String SSH_IP = "10.90.0.7";
	private static final String BROWSER_IP = "198.51.100.40";
	private static final Duration FEED_TIMEOUT = Duration.ofSeconds(10);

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
		registry.add("sessionlayer.oidc.redirect-uri", () -> "https://cp.example.test:8443/v1/auth/callback");
		registry.add("sessionlayer.locks.heartbeat-interval", () -> "PT0.2S");
	}

	@Autowired
	private OidcRpService oidcRpService;
	@Autowired
	private DeviceFlowService deviceFlowService;
	@Autowired
	private GroupSnapshotService snapshots;
	@Autowired
	private NodeRepository nodes;
	@Autowired
	private DpRuleRepository dpRules;
	@Autowired
	private SessionLimitPolicyRepository limitPolicies;
	@Autowired
	private AccessLockRepository accessLocks;
	@Autowired
	private LockFeedHub lockFeedHub;
	@Autowired
	private ServiceAccountRepository serviceAccounts;
	@Autowired
	private CaSignerService caSigner;
	@Autowired
	private BreakglassCredentialService breakglassCredentials;
	@Autowired
	private ObjectMapper objectMapper;

	private final List<UUID> createdRules = new ArrayList<>();
	private final List<UUID> createdPolicies = new ArrayList<>();
	private final List<UUID> createdLocks = new ArrayList<>();
	private final List<UUID> createdAccounts = new ArrayList<>();
	private final List<String> identities = new ArrayList<>();
	private final List<ManagedChannel> channels = new ArrayList<>();

	@AfterEach
	void removeEverythingGroupTargeted() {
		createdLocks.forEach(id -> {
			accessLocks.deleteById(id).block();
			lockFeedHub.publishRemoved(id);
		});
		createdPolicies.forEach(id -> limitPolicies.deleteById(id).block());
		createdRules.forEach(id -> dpRules.deleteById(id).block());
		createdAccounts.forEach(id -> serviceAccounts.deleteById(id).block());
		if (!identities.isEmpty()) {
			// Sessions this class opened would otherwise stay "live" and be named in
			// any later group lock's expansion.
			db.sql("UPDATE runtime.ssh_session SET ended_at = now(), end_reason = 'closed' "
					+ "WHERE identity = ANY(:ids) AND ended_at IS NULL").bind("ids", identities.toArray(String[]::new))
					.fetch().rowsUpdated().block();
		}
		channels.forEach(AbstractMtlsIT::shutdown);
	}

	// OuterLegAuth -> Authorize, no hand-carried groups.

	@Test
	void aDeviceFlowLoginAuthorizesThroughAGroupRuleWithNoGroupsOnTheWire() {
		String group = "sre-" + unique();
		Scope scope = scope();
		allow(scope, groupsSelector(group), "deploy");
		EnrolledGateway gateway = enroll("gw-grp-device-" + unique());
		String identity = identity("dev");

		// The Gateway starts the flow; the user signs in at the IdP and approves.
		BeginDeviceFlowResponse begun = outerLeg(gateway)
				.beginDeviceFlow(BeginDeviceFlowRequest.newBuilder().setSourceIp(SSH_IP).build());
		DeviceFlow flow = deviceFlowService.pendingByUserCode(begun.getUserCode()).block();
		OidcRpService.LoginResult login = signIn("device", flow.id(), identity, List.of(group));
		deviceFlowService.approve(login.deviceFlowId(), login.identity(), BROWSER_IP).block();

		// The Gateway learns the identity - and no groups - from the poll.
		PollDeviceFlowResponse polled = outerLeg(gateway)
				.pollDeviceFlow(PollDeviceFlowRequest.newBuilder().setDeviceCode(begun.getDeviceCode()).build());
		assertThat(polled.getStatus()).isEqualTo(DeviceFlowStatus.DEVICE_FLOW_STATUS_APPROVED);
		ResolvedIdentity resolved = polled.getIdentity();
		assertThat(resolved.getIdentity()).isEqualTo(identity);
		assertThat(resolved.getGroupsList()).isEmpty();

		AuthorizeResponse response = authorize(gateway, resolved.getIdentity(), List.of(), scope.nodeName(), "deploy");

		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(context(response).getIdentityGroupsList()).containsExactly(group);
		assertThat(captureSources(identity)).containsExactly("device_flow");
	}

	@Test
	void aUserCertLoginAfterAWebSignInAuthorizesThroughAGroupRule() {
		String group = "dba-" + unique();
		Scope scope = scope();
		allow(scope, groupsSelector(group), "deploy");
		EnrolledGateway gateway = enroll("gw-grp-cert-" + unique());
		String identity = identity("cert");
		byte[] cert = signUserCert(identity, List.of("deploy"));

		ResolvedIdentity before = resolveUserCert(gateway, cert);
		assertThat(before.getResolved()).isTrue();
		assertThat(authorize(gateway, before.getIdentity(), List.of(), scope.nodeName(), "deploy").getDecision())
				.as("no snapshot yet: a group allow cannot match").isEqualTo(Decision.DECISION_DENY);

		signIn("web_login", null, identity, List.of(group));

		ResolvedIdentity after = resolveUserCert(gateway, cert);
		assertThat(after.getGroupsList()).isEmpty();
		AuthorizeResponse response = authorize(gateway, after.getIdentity(), after.getPrincipalsList(), List.of(),
				scope.nodeName(), "deploy");
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(context(response).getIdentityGroupsList()).containsExactly(group);
		assertThat(captureSources(identity)).containsExactly("web_login");
	}

	@Test
	void groupsTheGatewaySuppliesHaveNoEffect() {
		String allowGroup = "ops-" + unique();
		String deniedGroup = "contractors-" + unique();
		Scope scope = scope();
		EnrolledGateway gateway = enroll("gw-grp-forged-" + unique());

		// A forged group cannot earn a group allow.
		allow(scope, groupsSelector(allowGroup), "deploy");
		String outsider = identity("outsider");
		assertThat(authorize(gateway, outsider, List.of(allowGroup), scope.nodeName(), "deploy").getDecision())
				.isEqualTo(Decision.DECISION_DENY);

		// Omitting or replacing groups cannot dodge a group deny.
		String contractor = identity("contractor");
		allow(scope, identitiesSelector(contractor), "deploy");
		deny(scope, groupsSelector(deniedGroup));
		signIn("web_login", null, contractor, List.of(deniedGroup));
		assertThat(authorize(gateway, contractor, List.of(), scope.nodeName(), "deploy").getDecision())
				.isEqualTo(Decision.DECISION_DENY);
		assertThat(authorize(gateway, contractor, List.of("staff"), scope.nodeName(), "deploy").getDecision())
				.isEqualTo(Decision.DECISION_DENY);

		// And the signed context carries the CP's groups, never the forged ones.
		String member = identity("member");
		signIn("web_login", null, member, List.of(allowGroup));
		AuthorizeResponse allowed = authorize(gateway, member, List.of("forged-" + unique()), scope.nodeName(),
				"deploy");
		assertThat(allowed.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(context(allowed).getIdentityGroupsList()).containsExactly(allowGroup);
	}

	@Test
	void aSignInWithoutTheGroupsClaimCannotShedADeniedGroup() {
		String deniedGroup = "contractors-" + unique();
		Scope scope = scope();
		EnrolledGateway gateway = enroll("gw-grp-scope-" + unique());
		String contractor = identity("scoped");
		allow(scope, identitiesSelector(contractor), "deploy");
		deny(scope, groupsSelector(deniedGroup));
		signIn("web_login", null, contractor, List.of(deniedGroup));

		// The browser carries the authorize request, so the user can drop the groups
		// scope: the IdP then issues a valid token with no groups claim at all.
		signIn("web_login", null, contractor, null);

		assertThat(snapshots.membership(contractor, Instant.now()).block().restrictiveGroups())
				.containsExactly(deniedGroup);
		assertThat(decision(gateway, contractor, scope)).isEqualTo(Decision.DECISION_DENY);
		assertThat(captureSources(contractor)).containsExactly("web_login");
	}

	// Fresh / stale / missing x allow / deny / lock / limit.

	@Test
	void aGroupAllowNeedsAFreshSnapshot() {
		String group = "web-" + unique();
		Scope scope = scope();
		allow(scope, groupsSelector(group), "deploy");
		EnrolledGateway gateway = enroll("gw-grp-allow-" + unique());

		String fresh = identity("fresh");
		signIn("web_login", null, fresh, List.of(group));
		String stale = identity("stale");
		staleSnapshot(stale, group);
		String missing = identity("missing");

		assertThat(decision(gateway, fresh, scope)).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(decision(gateway, stale, scope)).isEqualTo(Decision.DECISION_DENY);
		assertThat(decision(gateway, missing, scope)).isEqualTo(Decision.DECISION_DENY);
	}

	@Test
	void aGroupDenyAppliesToMembersAndToUnknownMembership() {
		String deniedGroup = "contractors-" + unique();
		Scope scope = scope();
		Cast cast = cast(scope, deniedGroup);
		deny(scope, groupsSelector(deniedGroup));
		EnrolledGateway gateway = enroll("gw-grp-deny-" + unique());

		assertThat(decision(gateway, cast.freshMember(), scope)).isEqualTo(Decision.DECISION_DENY);
		assertThat(decisionAudit(cast.freshMember())).containsEntry("reason", "EXPLICIT_DENY")
				.containsEntry("group_membership", "fresh").doesNotContainKey("group_membership_unknown_deny");

		assertThat(decision(gateway, cast.freshNonMember(), scope)).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(decision(gateway, cast.machine(), scope)).isEqualTo(Decision.DECISION_ALLOW);

		assertThat(decision(gateway, cast.staleNonMember(), scope)).isEqualTo(Decision.DECISION_DENY);
		assertThat(decisionAudit(cast.staleNonMember())).containsEntry("reason", "EXPLICIT_DENY")
				.containsEntry("group_membership", "stale").containsEntry("group_membership_unknown_deny", "true");

		assertThat(decision(gateway, cast.missing(), scope)).isEqualTo(Decision.DECISION_DENY);
		assertThat(decisionAudit(cast.missing())).containsEntry("group_membership", "missing")
				.containsEntry("group_membership_unknown_deny", "true");
	}

	@Test
	void aGroupLockAppliesToMembersAndToUnknownMembership() {
		String lockedGroup = "suspended-" + unique();
		Scope scope = scope();
		Cast cast = cast(scope, lockedGroup);
		lock(groupsSelector(lockedGroup));
		EnrolledGateway gateway = enroll("gw-grp-lock-" + unique());

		assertThat(decision(gateway, cast.freshMember(), scope)).isEqualTo(Decision.DECISION_DENY);
		assertThat(decisionAudit(cast.freshMember())).containsEntry("reason", "LOCKED")
				.doesNotContainKey("group_membership_unknown_deny");
		assertThat(decision(gateway, cast.freshNonMember(), scope)).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(decision(gateway, cast.machine(), scope)).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(decision(gateway, cast.staleNonMember(), scope)).isEqualTo(Decision.DECISION_DENY);
		assertThat(decisionAudit(cast.staleNonMember())).containsEntry("reason", "LOCKED")
				.containsEntry("group_membership_unknown_deny", "true");
		assertThat(decision(gateway, cast.missing(), scope)).isEqualTo(Decision.DECISION_DENY);
		assertThat(decisionAudit(cast.missing())).containsEntry("reason", "LOCKED")
				.containsEntry("group_membership_unknown_deny", "true");
	}

	@Test
	void aGroupSessionLimitAppliesToMembersAndToUnknownMembership() {
		String limitedGroup = "interns-" + unique();
		Scope scope = scope();
		Cast cast = cast(scope, limitedGroup);
		ObjectNode selector = groupsSelector(limitedGroup);
		createdPolicies.add(
				limitPolicies.save(SessionLimitPolicy.create("one-session-" + unique(), selector, 1, null, null, "api"))
						.block().id());
		EnrolledGateway gateway = enroll("gw-grp-limit-" + unique());
		Integer previousDefault = clearDefaultConcurrencyLimit();
		try {
			for (String identity : List.of(cast.freshMember(), cast.freshNonMember(), cast.staleNonMember(),
					cast.missing(), cast.machine())) {
				assertThat(decision(gateway, identity, scope)).as("first session of %s", identity)
						.isEqualTo(Decision.DECISION_ALLOW);
			}
			assertThat(decision(gateway, cast.freshMember(), scope)).isEqualTo(Decision.DECISION_DENY);
			assertThat(decisionAudit(cast.freshMember())).containsEntry("reason", "CONCURRENT_SESSION_LIMIT")
					.doesNotContainKey("group_membership_unknown_deny");
			assertThat(decision(gateway, cast.freshNonMember(), scope)).isEqualTo(Decision.DECISION_ALLOW);
			assertThat(decision(gateway, cast.machine(), scope)).isEqualTo(Decision.DECISION_ALLOW);
			assertThat(decision(gateway, cast.staleNonMember(), scope)).isEqualTo(Decision.DECISION_DENY);
			assertThat(decisionAudit(cast.staleNonMember())).containsEntry("reason", "CONCURRENT_SESSION_LIMIT")
					.containsEntry("group_membership_unknown_deny", "true");
			assertThat(decision(gateway, cast.missing(), scope)).isEqualTo(Decision.DECISION_DENY);
			assertThat(decisionAudit(cast.missing())).containsEntry("group_membership_unknown_deny", "true");
		} finally {
			restoreDefaultConcurrencyLimit(previousDefault);
		}
	}

	@Test
	void breakGlassIgnoresUnknownMembershipButHonoursAKnownMember() {
		String lockedGroup = "frozen-" + unique();
		lock(groupsSelector(lockedGroup));
		Scope scope = scope();
		EnrolledGateway gateway = enroll("gw-grp-bg-" + unique());
		String principal = "bg" + unique().substring(0, 6);

		String neverSignedIn = identity("bg-unknown");
		assertThat(breakglass(gateway, neverSignedIn, principal, scope).getDecision())
				.as("break-glass must not depend on the IdP").isEqualTo(Decision.DECISION_ALLOW);
		// The review of the activation must see that the group lock could not be
		// checked against anything the IdP asserted.
		assertThat(decisionAudit(neverSignedIn)).containsEntry("access_model", "breakglass")
				.containsEntry("group_membership", "missing").containsEntry("group_membership_unknown_ignored", "true");
		assertThat(activationAudit(neverSignedIn)).containsEntry("group_membership", "missing")
				.containsEntry("group_membership_unknown_ignored", "true");

		String stale = identity("bg-stale");
		staleSnapshot(stale, "staff-" + unique());
		assertThat(breakglass(gateway, stale, principal, scope).getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(decisionAudit(stale)).containsEntry("group_membership", "stale")
				.containsEntry("group_membership_unknown_ignored", "true");

		String member = identity("bg-member");
		signIn("web_login", null, member, List.of(lockedGroup));
		assertThat(breakglass(gateway, member, principal, scope).getDecision()).isEqualTo(Decision.DECISION_DENY);
		assertThat(decisionAudit(member)).containsEntry("reason", "LOCKED").containsEntry("group_membership", "fresh")
				.doesNotContainKey("group_membership_unknown_ignored");
	}

	// The snapshot itself.

	@Test
	void capturesAreMonotonicAndAudited() {
		String identity = identity("mono");
		Instant now = Instant.now();
		assertThat(snapshots.observeBearer(identity, List.of("a"), now.minusSeconds(3600), "sub-1").block()).isTrue();
		assertThat(snapshots.observeBearer(identity, List.of("b"), now.minusSeconds(7200), "sub-1").block())
				.as("an older token never rolls membership back").isFalse();
		assertThat(snapshots.membership(identity, Instant.now()).block().restrictiveGroups()).containsExactly("a");

		signIn("web_login", null, identity, List.of("c"));
		assertThat(snapshots.membership(identity, Instant.now()).block().restrictiveGroups()).containsExactly("c");
		assertThat(captureSources(identity)).containsExactly("rest_bearer", "web_login");
	}

	@Test
	void aServiceAccountHasKnownEmptyMembership() {
		String name = "robot-" + unique();
		createdAccounts.add(serviceAccounts
				.save(ServiceAccount.create(name, "ci", "private_key_jwt", null, "api")).block().id());
		var membership = snapshots.membership(name, Instant.now()).block();
		assertThat(membership.label()).isEqualTo("machine");
		assertThat(membership.restrictUnknown()).isFalse();
	}

	// The lock feed.

	@Test
	void aGroupLockOnTheFeedNamesTheLiveSessionsItCovers() {
		String lockedGroup = "feed-" + unique();
		Scope scope = scope();
		Cast cast = cast(scope, lockedGroup);
		EnrolledGateway gateway = enroll("gw-grp-feed-" + unique());
		for (String identity : List.of(cast.freshMember(), cast.freshNonMember(), cast.staleNonMember(), cast.missing(),
				cast.machine())) {
			assertThat(decision(gateway, identity, scope)).isEqualTo(Decision.DECISION_ALLOW);
		}

		try (FeedStream feed = openFeed(gateway)) {
			feed.await(LockEvent::hasSnapshot);
			AccessLock lock = lock(groupsSelector(lockedGroup));
			lockFeedHub.publishAdded(lock);

			Lock added = feed.await(e -> e.hasAdded() && e.getAdded().getLockId().equals(lock.id().toString()))
					.getAdded();
			assertThat(added.getTarget().getGroupsList()).containsExactly(lockedGroup);
			assertThat(added.getTarget().getIdentitiesList())
					.contains(cast.freshMember(), cast.staleNonMember(), cast.missing())
					.doesNotContain(cast.freshNonMember(), cast.machine());

			// The non-member is added to the group at the IdP and signs in: the CP
			// re-sends the lock, now naming them, so their live session is torn down.
			signIn("web_login", null, cast.freshNonMember(), List.of(lockedGroup));
			Lock resent = feed.await(e -> e.hasAdded() && e.getAdded().getLockId().equals(lock.id().toString())
					&& e.getAdded().getTarget().getIdentitiesList().contains(cast.freshNonMember())).getAdded();
			assertThat(resent.getTarget().getIdentitiesList()).contains(cast.freshMember());
		}

		try (FeedStream reconnected = openFeed(gateway)) {
			Lock inSnapshot = reconnected.await(LockEvent::hasSnapshot).getSnapshot().getLocksList().stream()
					.filter(l -> l.getTarget().getGroupsList().contains(lockedGroup)).findFirst().orElseThrow();
			assertThat(inSnapshot.getTarget().getIdentitiesList())
					.contains(cast.freshMember(), cast.freshNonMember(), cast.staleNonMember(), cast.missing())
					.doesNotContain(cast.machine());
		}
	}

	// Fixtures.

	/** One node with its own label, so rules scoped to it touch no other test. */
	private record Scope(String nodeName, String labelValue) {
	}

	/**
	 * Identities in each membership state, all allowed on the scope by identity.
	 */
	private record Cast(String freshMember, String freshNonMember, String staleNonMember, String missing,
			String machine) {
	}

	private Scope scope() {
		String label = unique();
		ObjectNode labels = JSON.objectNode().put("w109", label);
		Node node = nodes.save(Node.create("grp-node-" + unique(), null, labels, "agent", "active", null)).block();
		return new Scope(node.name(), label);
	}

	private Cast cast(Scope scope, String group) {
		String freshMember = identity("member");
		signIn("web_login", null, freshMember, List.of(group));
		String freshNonMember = identity("staff");
		signIn("web_login", null, freshNonMember, List.of("staff-" + unique()));
		String staleNonMember = identity("stale");
		staleSnapshot(staleNonMember, "staff-" + unique());
		String missing = identity("missing");
		String machine = "robot-" + unique();
		identities.add(machine);
		createdAccounts.add(serviceAccounts
				.save(ServiceAccount.create(machine, "ci", "private_key_jwt", null, "api")).block().id());
		allow(scope, identitiesSelector(freshMember, freshNonMember, staleNonMember, missing, machine), "deploy");
		return new Cast(freshMember, freshNonMember, staleNonMember, missing, machine);
	}

	private String identity(String prefix) {
		String identity = prefix + "-" + unique() + "@corp.example";
		identities.add(identity);
		return identity;
	}

	// A snapshot asserted 13 hours ago: past the 12h default TTL.
	private void staleSnapshot(String identity, String group) {
		assertThat(snapshots
				.observeBearer(identity, List.of(group), Instant.now().minus(Duration.ofHours(13)), "sub-" + unique())
				.block()).isTrue();
	}

	private OidcRpService.LoginResult signIn(String purpose, UUID deviceFlowId, String identity, List<String> groups) {
		String authorizeUrl = oidcRpService.beginLogin(purpose, deviceFlowId, BROWSER_IP).block();
		Map<String, String> params = UriComponentsBuilder.fromUri(URI.create(authorizeUrl)).build().getQueryParams()
				.toSingleValueMap();
		String code = "code-" + UUID.randomUUID();
		IDP.registerCode(code, "sub-" + unique(), identity, groups, CLIENT_ID, params.get("nonce"),
				Instant.now().plusSeconds(300));
		return oidcRpService.handleCallback(code, params.get("state"), BROWSER_IP).block();
	}

	private void allow(Scope scope, ObjectNode identitySelector, String principal) {
		createdRules.add(dpRules.save(DpRule.create("grp-allow-" + unique(), identitySelector, labelSelector(scope),
				null, List.of(principal), 3600, List.of("shell"), "allow", "api")).block().id());
	}

	private void deny(Scope scope, ObjectNode identitySelector) {
		createdRules.add(dpRules.save(DpRule.create("grp-deny-" + unique(), identitySelector, labelSelector(scope),
				null, List.of(), null, List.of(), "deny", "api")).block().id());
	}

	private AccessLock lock(ObjectNode target) {
		AccessLock saved = accessLocks.save(AccessLock.create(target, "strict", null, null, "incident", "tester"))
				.block();
		createdLocks.add(saved.id());
		return saved;
	}

	private static ObjectNode labelSelector(Scope scope) {
		return JSON.objectNode().set("w109", JSON.objectNode().put("op", "eq").put("value", scope.labelValue()));
	}

	private static ObjectNode groupsSelector(String... groups) {
		ObjectNode selector = JSON.objectNode();
		selector.set("groups", strings(groups));
		return selector;
	}

	private static ObjectNode identitiesSelector(String... identities) {
		ObjectNode selector = JSON.objectNode();
		selector.set("identities", strings(identities));
		return selector;
	}

	private static ArrayNode strings(String... values) {
		ArrayNode array = JSON.arrayNode();
		for (String value : values) {
			array.add(value);
		}
		return array;
	}

	private Integer clearDefaultConcurrencyLimit() {
		Integer previous = db
				.sql("SELECT default_max_concurrent_sessions AS n FROM config.operator_settings WHERE singleton = true")
				.map(row -> Optional.ofNullable(row.get("n", Integer.class))).one().blockOptional()
				.flatMap(value -> value).orElse(null);
		db.sql("UPDATE config.operator_settings SET default_max_concurrent_sessions = NULL WHERE singleton = true")
				.fetch().rowsUpdated().block();
		return previous;
	}

	private void restoreDefaultConcurrencyLimit(Integer previous) {
		var statement = db
				.sql("UPDATE config.operator_settings SET default_max_concurrent_sessions = :n WHERE singleton = true");
		(previous == null ? statement.bindNull("n", Integer.class) : statement.bind("n", previous)).fetch()
				.rowsUpdated().block();
	}

	private List<String> captureSources(String identity) {
		return db
				.sql("SELECT detail->>'source' AS source FROM runtime.audit_event "
						+ "WHERE action = 'groups.snapshot.capture' AND subject = :identity ORDER BY seq")
				.bind("identity", identity).map(row -> row.get("source", String.class)).all().collectList().block();
	}

	private Map<String, String> decisionAudit(String identity) {
		return auditDetail("SELECT detail::text AS d FROM runtime.audit_event WHERE action = 'authz.decision' "
				+ "AND subject = :identity ORDER BY seq DESC LIMIT 1", identity);
	}

	// The activation is recorded with the break-glass identity as its actor.
	private Map<String, String> activationAudit(String identity) {
		return auditDetail("SELECT detail::text AS d FROM runtime.audit_event WHERE action = 'breakglass.activation' "
				+ "AND actor = :identity ORDER BY seq DESC LIMIT 1", identity);
	}

	private Map<String, String> auditDetail(String sql, String identity) {
		String detail = db.sql(sql).bind("identity", identity).map(row -> row.get("d", String.class)).one().block();
		Map<String, String> out = new TreeMap<>();
		objectMapper.readTree(detail).properties().forEach(e -> out.put(e.getKey(), e.getValue().asString()));
		return out;
	}

	// gRPC calls.

	private Decision decision(EnrolledGateway gateway, String identity, Scope scope) {
		return authorize(gateway, identity, List.of(), scope.nodeName(), "deploy").getDecision();
	}

	private AuthorizeResponse authorize(EnrolledGateway gateway, String identity, List<String> handCarriedGroups,
			String nodeName, String principal) {
		return authorize(gateway, identity, List.of(), handCarriedGroups, nodeName, principal);
	}

	private AuthorizeResponse authorize(EnrolledGateway gateway, String identity, List<String> credentialPrincipals,
			List<String> handCarriedGroups, String nodeName, String principal) {
		AuthorizeRequest request = AuthorizeRequest.newBuilder().setIdentity(identity)
				.addAllIdentityGroups(handCarriedGroups).setNodeName(nodeName).setRequestedPrincipal(principal)
				.setSourceIp(SSH_IP).setSessionId(UUID.randomUUID().toString())
				.addAllCredentialPrincipals(credentialPrincipals).build();
		return call(gateway, channel -> AuthorizationGrpc.newBlockingStub(channel).authorize(request));
	}

	private AuthorizeResponse breakglass(EnrolledGateway gateway, String identity, String principal, Scope scope) {
		String code = breakglassCredentials
				.issueOfflineCodes(identity, List.of(principal), null, null, 1, null, "admin").block().rawCodes()
				.get(0);
		String nodeId = nodes.findByName(scope.nodeName()).block().id().toString();
		var resolution = outerLeg(gateway).resolveBreakglassCode(
				ResolveBreakglassCodeRequest.newBuilder().setCode(code).setSourceIp(SSH_IP).setNodeId(nodeId).build())
				.getResolution();
		assertThat(resolution.getIdentity().getResolved()).isTrue();
		AuthorizeRequest request = AuthorizeRequest.newBuilder().setIdentity(identity).setNodeId(nodeId)
				.setRequestedPrincipal(principal).setSourceIp(SSH_IP).setSessionId(UUID.randomUUID().toString())
				.setBreakglassToken(resolution.getBreakglassToken()).build();
		return call(gateway, channel -> AuthorizationGrpc.newBlockingStub(channel).authorize(request));
	}

	private ResolvedIdentity resolveUserCert(EnrolledGateway gateway, byte[] cert) {
		return outerLeg(gateway).resolveUserCert(ResolveUserCertRequest.newBuilder()
				.setCertificateBlob(ByteString.copyFrom(cert)).setSourceIp(SSH_IP).build()).getIdentity();
	}

	private OuterLegAuthGrpc.OuterLegAuthBlockingStub outerLeg(EnrolledGateway gateway) {
		ManagedChannel channel = channel(gateway);
		channels.add(channel);
		return OuterLegAuthGrpc.newBlockingStub(channel);
	}

	private <T> T call(EnrolledGateway gateway, Function<ManagedChannel, T> rpc) {
		ManagedChannel channel = channel(gateway);
		try {
			return rpc.apply(channel);
		} finally {
			shutdown(channel);
		}
	}

	private ManagedChannel channel(EnrolledGateway gateway) {
		SslContext ssl = MtlsTestSupport.clientSslContext(caCertificate(), gateway.certificate(),
				gateway.keyPair().getPrivate());
		return MtlsTestSupport.channel(grpcPort(), ssl);
	}

	private byte[] signUserCert(String identity, List<String> principals) {
		SshCertSigner signer = caSigner.activeSigner("user").block();
		KeyPair userKey = MtlsTestSupport.generateEcKeyPair();
		CertificateParameters params = new CertificateParameters(1L, CertType.USER, identity, principals,
				Instant.now().minusSeconds(120), Instant.now().plusSeconds(600),
				new TreeMap<>(CertificateParameters.BYTE_ORDER), new TreeSet<>(CertificateParameters.BYTE_ORDER));
		OpenSshCertificate cert = signer
				.signCertificate(new CertificateRequest((ECPublicKey) userKey.getPublic(), params));
		return cert.blob();
	}

	private static String unique() {
		return UUID.randomUUID().toString().substring(0, 8);
	}

	private static DecisionContext context(AuthorizeResponse response) {
		try {
			return DecisionContext.parseFrom(response.getSignedContext());
		} catch (Exception e) {
			throw new AssertionError("signed context did not parse", e);
		}
	}

	private FeedStream openFeed(EnrolledGateway gateway) {
		ManagedChannel channel = channel(gateway);
		BlockingQueue<LockEvent> events = new LinkedBlockingQueue<>();
		LockFeedGrpc.newStub(channel).streamLocks(StreamLocksRequest.newBuilder().build(), new StreamObserver<>() {
			@Override
			public void onNext(LockEvent event) {
				events.add(event);
			}

			@Override
			public void onError(Throwable error) {
				// Channel shutdown surfaces as CANCELLED; the test asserts on delivered events.
			}

			@Override
			public void onCompleted() {
			}
		});
		return new FeedStream(channel, events);
	}

	private record FeedStream(ManagedChannel channel, BlockingQueue<LockEvent> events) implements AutoCloseable {

		LockEvent await(Predicate<LockEvent> predicate) {
			long deadline = System.nanoTime() + FEED_TIMEOUT.toNanos();
			while (System.nanoTime() < deadline) {
				LockEvent event;
				try {
					event = events.poll(200, TimeUnit.MILLISECONDS);
				} catch (InterruptedException e) {
					Thread.currentThread().interrupt();
					throw new AssertionError("interrupted waiting for a lock event", e);
				}
				if (event != null && predicate.test(event)) {
					return event;
				}
			}
			throw new AssertionError("expected lock event did not arrive within " + FEED_TIMEOUT);
		}

		@Override
		public void close() {
			AbstractMtlsIT.shutdown(channel);
		}
	}
}
