package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;

import com.google.protobuf.ByteString;
import io.grpc.ManagedChannel;
import io.grpc.stub.StreamObserver;
import io.netty.handler.ssl.SslContext;
import io.sessionlayer.controlplane.auth.Secrets;
import io.sessionlayer.controlplane.authz.GroupMembership;
import io.sessionlayer.controlplane.authz.Identities;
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
import io.sessionlayer.controlplane.oidc.GroupsClaim;
import io.sessionlayer.controlplane.oidc.OidcRpService;
import io.sessionlayer.controlplane.support.StubIdp;
import java.net.URI;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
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
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Function;
import java.util.function.Predicate;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.annotation.DirtiesContext;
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
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
class GroupSnapshotAuthorizeIT extends AbstractMtlsIT {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
	private static final String CLIENT_ID = "sessionlayer-cp";
	private static final String SSH_IP = "10.90.0.7";
	private static final String BROWSER_IP = "198.51.100.40";
	private static final Duration FEED_TIMEOUT = Duration.ofSeconds(10);

	// Each test token is issued a whole second after the previous one. A token's
	// iat has one-second resolution and captures are strictly monotonic in it,
	// so two sign-ins in the same second would make the second one a no-op; a
	// real IdP does not issue a user two tokens a second apart.
	private static final AtomicLong ISSUED = new AtomicLong();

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
		registry.add("sessionlayer.oidc.redirect-uri", () -> "https://cp.example.test:8443/v1/auth/callback");
		registry.add("sessionlayer.locks.heartbeat-interval", () -> "PT0.2S");
		registry.add("sessionlayer.locks.resync-interval", () -> "PT1S");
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

		// The Gateway starts the flow. In the browser that entered the code the
		// user signs in at the IdP (the groups are captured from that token), then
		// explicitly approves on the confirmation page.
		BeginDeviceFlowResponse begun = outerLeg(gateway)
				.beginDeviceFlow(BeginDeviceFlowRequest.newBuilder().setSourceIp(SSH_IP).build());
		DeviceFlow flow = deviceFlowService.pendingByUserCode(begun.getUserCode()).block();
		String binding = "binding-" + UUID.randomUUID();
		String authorizeUrl = oidcRpService.beginLogin("device", flow.id(), BROWSER_IP, Secrets.sha256Hex(binding))
				.block();
		Map<String, String> params = UriComponentsBuilder.fromUri(URI.create(authorizeUrl)).build().getQueryParams()
				.toSingleValueMap();
		String code = "code-" + UUID.randomUUID();
		IDP.registerCode(code, subjectOf(identity), identity, List.of(group), CLIENT_ID, params.get("nonce"),
				Instant.now().plusSeconds(300));
		OidcRpService.LoginResult login = oidcRpService.handleCallback(code, params.get("state"), BROWSER_IP, binding)
				.block();
		String confirmToken = oidcRpService.issueConfirmation(login.loginId()).block();
		OidcRpService.Confirmation confirmed = oidcRpService.consumeConfirmation(login.loginId(), confirmToken, binding)
				.block();
		deviceFlowService.approve(confirmed.deviceFlowId(), confirmed.identity(), BROWSER_IP).block();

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

	/**
	 * Every outer leg is held to the sign-in rules. KELVIN SIGN folds to ASCII k,
	 * so a user certificate whose key id spells kate's address with it would
	 * otherwise authorize as kate: the key id resolves to no one, and an Authorize
	 * naming it is refused, audited, before it is folded. A malformed
	 * service-account principal is refused the same way.
	 */
	@Test
	void anIdentityThatCouldPassForAnotherIsRefusedOnEveryLeg() {
		Scope scope = scope();
		String kate = identity("kate");
		allow(scope, identitiesSelector(kate), "deploy");
		EnrolledGateway gateway = enroll("gw-confusable-" + unique());
		assertThat(decision(gateway, kate, scope)).isEqualTo(Decision.DECISION_ALLOW);

		String kelvin = "\u212A" + kate.substring(1);
		assertThat(resolveUserCert(gateway, signUserCert(kelvin, List.of("deploy"))).getResolved()).isFalse();
		assertThat(decision(gateway, kelvin, scope)).isEqualTo(Decision.DECISION_DENY);
		assertThat(decisionAudit(kelvin)).containsEntry("note", "identity_not_accepted");

		String shouting = "SA:robot-" + unique();
		identities.add(shouting);
		assertThat(decision(gateway, shouting, scope)).isEqualTo(Decision.DECISION_DENY);
		assertThat(decisionAudit(shouting)).containsEntry("note", "identity_not_accepted");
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

	@Test
	void aMalformedGroupsClaimMakesMembershipUnknown() {
		String group = "ops-" + unique();
		Scope scope = scope();
		allow(scope, groupsSelector(group), "deploy");
		EnrolledGateway gateway = enroll("gw-grp-malformed-" + unique());
		String identity = identity("malformed");
		signIn("web_login", null, identity, List.of(group));
		assertThat(decision(gateway, identity, scope)).isEqualTo(Decision.DECISION_ALLOW);

		// A claim the CP cannot read must not leave the previous assertion vouching.
		signIn("web_login", null, identity, subjectOf(identity), Map.of(group, true), nextIssuedAt());

		assertThat(snapshots.membership(identity, Instant.now()).block().status())
				.isEqualTo(GroupMembership.Status.STALE);
		assertThat(decision(gateway, identity, scope)).isEqualTo(Decision.DECISION_DENY);
		assertThat(captureFailure(identity)).containsEntry("outcome", "failure")
				.containsEntry("reason", "groups_claim_malformed").containsEntry("snapshot_invalidated", "true");
	}

	@Test
	void aCaptureThatFailsInvalidatesTheOldSnapshot() throws Exception {
		String group = "sre-" + unique();
		String poison = "poison-" + unique();
		Scope scope = scope();
		allow(scope, groupsSelector(group), "deploy");
		EnrolledGateway gateway = enroll("gw-grp-fail-" + unique());
		String identity = identity("fail");
		signIn("web_login", null, identity, List.of(group));
		assertThat(decision(gateway, identity, scope)).isEqualTo(Decision.DECISION_ALLOW);

		// The store refuses this one capture, as a full disk or a lost connection
		// would; the sign-in still completes.
		try (PoisonGroup ignored = poisonGroup(poison)) {
			assertThat(signIn("web_login", null, identity, List.of(group, poison))).isNotNull();
		}

		assertThat(snapshots.membership(identity, Instant.now()).block().status())
				.isEqualTo(GroupMembership.Status.STALE);
		assertThat(decision(gateway, identity, scope)).isEqualTo(Decision.DECISION_DENY);
		assertThat(captureFailure(identity)).containsEntry("reason", "capture_error")
				.containsEntry("snapshot_invalidated", "true");
	}

	@Test
	void aControlCharacterInAGroupNameDropsThatNameNotTheCapture() {
		String group = "sre-" + unique();
		Scope scope = scope();
		allow(scope, groupsSelector(group), "deploy");
		EnrolledGateway gateway = enroll("gw-grp-nul-" + unique());
		String identity = identity("nul");
		signIn("web_login", null, identity, List.of(group));
		assertThat(decision(gateway, identity, scope)).isEqualTo(Decision.DECISION_ALLOW);

		// Removed from the group; the new token also carries a name with a NUL.
		signIn("web_login", null, identity, List.of("staff", "x\u0000y"));

		assertThat(snapshots.membership(identity, Instant.now()).block().restrictiveGroups()).containsExactly("staff");
		assertThat(decision(gateway, identity, scope)).isEqualTo(Decision.DECISION_DENY);
	}

	@Test
	void aDifferentIdpSubjectCannotTakeOverAFreshSnapshot() {
		String group = "dba-" + unique();
		Scope scope = scope();
		allow(scope, groupsSelector(group), "deploy");
		EnrolledGateway gateway = enroll("gw-grp-sub-" + unique());
		String identity = identity("reused");
		signIn("web_login", null, identity, List.of(group));
		assertThat(decision(gateway, identity, scope)).isEqualTo(Decision.DECISION_ALLOW);

		// Another IdP subject resolves to the same identity while the snapshot is
		// fresh: neither inherits nor overwrites, and nobody is vouched for.
		signIn("web_login", null, identity, "other-subject-" + unique(), List.of("staff"), nextIssuedAt());

		GroupMembership membership = snapshots.membership(identity, Instant.now()).block();
		assertThat(membership.status()).isEqualTo(GroupMembership.Status.STALE);
		assertThat(membership.restrictiveGroups()).containsExactly(group);
		assertThat(decision(gateway, identity, scope)).isEqualTo(Decision.DECISION_DENY);
		assertThat(captureFailure(identity)).containsEntry("outcome", "denied").containsEntry("reason",
				"subject_mismatch");

		// The rightful subject signing in again restores the snapshot.
		signIn("web_login", null, identity, List.of(group));
		assertThat(decision(gateway, identity, scope)).isEqualTo(Decision.DECISION_ALLOW);
	}

	@Test
	void aTokenWithoutASubjectIsRefusedAndMakesMembershipUnknown() {
		String group = "ops-" + unique();
		Scope scope = scope();
		allow(scope, groupsSelector(group), "deploy");
		EnrolledGateway gateway = enroll("gw-grp-nosub-" + unique());
		String identity = identity("nosub");
		signIn("web_login", null, identity, List.of(group));
		assertThat(decision(gateway, identity, scope)).isEqualTo(Decision.DECISION_ALLOW);

		// Without a sub the CP cannot tell whose groups these are: it counts as
		// another subject, so nothing is captured and the snapshot stops vouching.
		assertThat(snapshots.observeBearer(identity, GroupsClaim.asserted(List.of(group)), Instant.now(), null).block())
				.isFalse();

		assertThat(snapshots.membership(identity, Instant.now()).block().status())
				.isEqualTo(GroupMembership.Status.STALE);
		assertThat(decision(gateway, identity, scope)).isEqualTo(Decision.DECISION_DENY);
		assertThat(captureFailure(identity)).containsEntry("outcome", "denied")
				.containsEntry("reason", "subject_mismatch").containsEntry("subject", "missing");
	}

	@Test
	void theCallbackRecordsWhenTheIdpAssertedTheGroups() {
		String identity = identity("iat");
		Instant issuedAt = Instant.now().minus(Duration.ofHours(2)).truncatedTo(ChronoUnit.SECONDS);
		signIn("web_login", null, identity, subjectOf(identity), List.of("sre"), issuedAt);

		GroupMembership membership = snapshots.membership(identity, Instant.now()).block();
		assertThat(membership.assertedAt()).isEqualTo(issuedAt);
		assertThat(membership.status()).isEqualTo(GroupMembership.Status.FRESH);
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
			// An allow records when a limit policy selected the identity only because
			// its membership is unknown.
			assertThat(decisionAudit(cast.missing())).containsEntry("group_membership_unknown_limit", "true");
			assertThat(decisionAudit(cast.staleNonMember())).containsEntry("group_membership_unknown_limit", "true");
			assertThat(decisionAudit(cast.freshMember())).doesNotContainKey("group_membership_unknown_limit");
			assertThat(decisionAudit(cast.freshNonMember())).doesNotContainKey("group_membership_unknown_limit");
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
		assertThat(snapshots.observeBearer(identity, GroupsClaim.asserted(List.of("a")), now.minusSeconds(3600),
				subjectOf(identity)).block()).isTrue();
		assertThat(snapshots.observeBearer(identity, GroupsClaim.asserted(List.of("b")), now.minusSeconds(7200),
				subjectOf(identity)).block()).as("an older token never rolls membership back").isFalse();
		assertThat(snapshots.membership(identity, Instant.now()).block().restrictiveGroups()).containsExactly("a");

		signIn("web_login", null, identity, List.of("c"));
		assertThat(snapshots.membership(identity, Instant.now()).block().restrictiveGroups()).containsExactly("c");
		assertThat(captureSources(identity)).containsExactly("rest_bearer", "web_login");
	}

	@Test
	void aServiceAccountHasKnownEmptyMembership() {
		String name = "robot-" + unique();
		createdAccounts.add(
				serviceAccounts.save(ServiceAccount.create(name, "ci", "private_key_jwt", null, "api")).block().id());
		var membership = snapshots.membership(Identities.serviceAccount(name), Instant.now()).block();
		assertThat(membership.label()).isEqualTo("machine");
		assertThat(membership.restrictUnknown()).isFalse();
		// Only the sa: namespace names a machine: the bare name, or a person's identity
		// an account was named after, stays unknown.
		String person = identity("namesake");
		createdAccounts.add(
				serviceAccounts.save(ServiceAccount.create(person, "ci", "private_key_jwt", null, "api")).block().id());
		assertThat(snapshots.membership(name, Instant.now()).block().status())
				.isEqualTo(GroupMembership.Status.MISSING);
		assertThat(snapshots.membership(person, Instant.now()).block().status())
				.isEqualTo(GroupMembership.Status.MISSING);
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

	@Test
	void aSnapshotGoingStaleReachesTheFeedAtTheNextResync() {
		String lockedGroup = "frozen-" + unique();
		Scope scope = scope();
		EnrolledGateway gateway = enroll("gw-grp-stale-" + unique());
		String alice = identity("alice");
		signIn("web_login", null, alice, List.of("staff-" + unique()));
		allow(scope, identitiesSelector(alice), "deploy");
		assertThat(decision(gateway, alice, scope)).isEqualTo(Decision.DECISION_ALLOW);

		try (FeedStream feed = openFeed(gateway)) {
			feed.await(LockEvent::hasSnapshot);
			AccessLock lock = lock(groupsSelector(lockedGroup));
			lockFeedHub.publishAdded(lock);
			Lock added = feed.await(e -> e.hasAdded() && e.getAdded().getLockId().equals(lock.id().toString()))
					.getAdded();
			assertThat(added.getTarget().getIdentitiesList()).doesNotContain(alice);

			// Alice's assertion ages past the TTL while nobody signs in, so no capture
			// re-sends the lock. The periodic resync re-expands it and names her, and
			// the Gateway tears her open session down.
			db.sql("UPDATE runtime.identity_group_snapshot SET asserted_at = asserted_at - interval '13 hours' "
					+ "WHERE identity = :identity").bind("identity", alice).fetch().rowsUpdated().block();
			feed.await(e -> e.hasSnapshot()
					&& e.getSnapshot().getLocksList().stream().anyMatch(l -> l.getLockId().equals(lock.id().toString())
							&& l.getTarget().getIdentitiesList().contains(alice)));
		}
	}

	@Test
	void aGatewayCannotPushIdentitiesIntoAnotherGatewaysGroupLocks() {
		Scope scope = scope();
		allow(scope, JSON.objectNode().put("all", true), "guest");
		EnrolledGateway rogue = enroll("gw-grp-rogue-" + unique());
		EnrolledGateway honest = enroll("gw-grp-honest-" + unique());
		List<String> ghosts = new ArrayList<>();
		for (int i = 0; i < 3; i++) {
			String ghost = identity("ghost" + i);
			ghosts.add(ghost);
			assertThat(authorize(rogue, ghost, List.of(), scope.nodeName(), "guest").getDecision())
					.isEqualTo(Decision.DECISION_ALLOW);
		}

		try (FeedStream feed = openFeed(honest)) {
			feed.await(LockEvent::hasSnapshot);
			AccessLock lock = lock(groupsSelector("interns-" + unique()));
			lockFeedHub.publishAdded(lock);
			Lock added = feed.await(e -> e.hasAdded() && e.getAdded().getLockId().equals(lock.id().toString()))
					.getAdded();
			assertThat(added.getTarget().getIdentitiesList()).doesNotContainAnyElementsOf(ghosts);
			assertThat(added.getTarget().getAll()).isFalse();
		}
		// The sessions are the rogue Gateway's own, so its own feed still names them.
		try (FeedStream own = openFeed(rogue)) {
			Lock inSnapshot = own.await(LockEvent::hasSnapshot).getSnapshot().getLocksList().stream()
					.filter(l -> l.getTarget().getGroupsCount() > 0).findFirst().orElseThrow();
			assertThat(inSnapshot.getTarget().getIdentitiesList()).containsAll(ghosts);
		}
	}

	@Test
	void aGroupLockSparesABreakGlassSessionForUnknownMembershipOnly() {
		String lockedGroup = "frozen-" + unique();
		Scope scope = scope();
		EnrolledGateway gateway = enroll("gw-grp-bgfeed-" + unique());
		String principal = "bg" + unique().substring(0, 6);
		String mixed = identity("bg-mixed");
		String standingOnly = identity("standing-only");
		String knownMember = identity("bg-known");
		signIn("web_login", null, knownMember, List.of(lockedGroup));
		allow(scope, identitiesSelector(mixed, standingOnly), "deploy");
		assertThat(decision(gateway, mixed, scope)).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(decision(gateway, standingOnly, scope)).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(breakglass(gateway, mixed, principal, scope, "10.90.1.8").getDecision())
				.isEqualTo(Decision.DECISION_ALLOW);
		assertThat(breakglass(gateway, knownMember, principal, scope, "10.90.1.8").getDecision())
				.isEqualTo(Decision.DECISION_ALLOW);

		try (FeedStream feed = openFeed(gateway)) {
			feed.await(LockEvent::hasSnapshot);
			AccessLock lock = lock(groupsSelector(lockedGroup));
			lockFeedHub.publishAdded(lock);
			Lock added = feed.await(e -> e.hasAdded() && e.getAdded().getLockId().equals(lock.id().toString()))
					.getAdded();
			// Unknown membership alone: the standing-only identity is named, the one
			// holding a break-glass session is not (naming it would end that session
			// too). A last-known member is named, break-glass or not.
			assertThat(added.getTarget().getIdentitiesList()).contains(standingOnly, knownMember).doesNotContain(mixed);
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
		// An account named after the snapshot-less person must not make them a machine.
		createdAccounts.add(serviceAccounts.save(ServiceAccount.create(missing, "ci", "private_key_jwt", null, "api"))
				.block().id());
		String robot = "robot-" + unique();
		String machine = Identities.serviceAccount(robot);
		identities.add(machine);
		createdAccounts.add(
				serviceAccounts.save(ServiceAccount.create(robot, "ci", "private_key_jwt", null, "api")).block().id());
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
		assertThat(snapshots.observeBearer(identity, GroupsClaim.asserted(List.of(group)),
				Instant.now().minus(Duration.ofHours(13)), subjectOf(identity)).block()).isTrue();
	}

	private OidcRpService.LoginResult signIn(String purpose, UUID deviceFlowId, String identity, List<String> groups) {
		return signIn(purpose, deviceFlowId, identity, subjectOf(identity), groups, nextIssuedAt());
	}

	private static Instant nextIssuedAt() {
		return Instant.now().minusSeconds(600).plusSeconds(ISSUED.incrementAndGet());
	}

	// The IdP subject behind an identity: stable, as a real IdP's is.
	private static String subjectOf(String identity) {
		return "sub-" + identity;
	}

	/**
	 * A sign-in whose token has this subject, groups claim (any shape; null omits
	 * it) and iat.
	 */
	private OidcRpService.LoginResult signIn(String purpose, UUID deviceFlowId, String identity, String subject,
			Object groupsClaim, Instant issuedAt) {
		String authorizeUrl = oidcRpService.beginLogin(purpose, deviceFlowId, BROWSER_IP).block();
		Map<String, String> params = UriComponentsBuilder.fromUri(URI.create(authorizeUrl)).build().getQueryParams()
				.toSingleValueMap();
		String code = "code-" + UUID.randomUUID();
		IDP.registerCode(code, subject, identity, groupsClaim, CLIENT_ID, params.get("nonce"), issuedAt,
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

	private Map<String, String> captureFailure(String identity) {
		Map<String, String> detail = auditDetail(
				"SELECT detail::text AS d FROM runtime.audit_event WHERE action = 'groups.snapshot.capture' "
						+ "AND subject = :identity AND outcome <> 'success' ORDER BY seq DESC LIMIT 1",
				identity);
		String outcome = db
				.sql("SELECT outcome FROM runtime.audit_event WHERE action = 'groups.snapshot.capture' "
						+ "AND subject = :identity AND outcome <> 'success' ORDER BY seq DESC LIMIT 1")
				.bind("identity", identity).map(row -> row.get("outcome", String.class)).one().block();
		Map<String, String> out = new TreeMap<>(detail);
		out.put("outcome", outcome);
		return out;
	}

	/**
	 * Makes the store refuse any snapshot write that carries {@code group}, as an
	 * outage would. Installed as the schema owner, since the runtime role has no
	 * DDL; removed on close.
	 */
	private static PoisonGroup poisonGroup(String group) throws SQLException {
		String function = "w109_poison_" + group.replace('-', '_');
		try (Connection owner = POSTGRES.createConnection(""); Statement sql = owner.createStatement()) {
			sql.execute("CREATE FUNCTION runtime." + function + "() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "
					+ "IF '" + group + "' = ANY(NEW.groups) THEN RAISE EXCEPTION 'simulated storage failure'; "
					+ "END IF; RETURN NEW; END $$");
			sql.execute("CREATE TRIGGER " + function + " BEFORE INSERT OR UPDATE ON runtime.identity_group_snapshot "
					+ "FOR EACH ROW EXECUTE FUNCTION runtime." + function + "()");
		}
		return new PoisonGroup(function);
	}

	private record PoisonGroup(String function) implements AutoCloseable {
		@Override
		public void close() throws SQLException {
			try (Connection owner = POSTGRES.createConnection(""); Statement sql = owner.createStatement()) {
				sql.execute("DROP TRIGGER " + function + " ON runtime.identity_group_snapshot");
				sql.execute("DROP FUNCTION runtime." + function + "()");
			}
		}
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
		return breakglass(gateway, identity, principal, scope, SSH_IP);
	}

	// Offline-code resolution is rate-limited per source address, so a test that
	// needs many break-glass connects spreads them over its own address.
	private AuthorizeResponse breakglass(EnrolledGateway gateway, String identity, String principal, Scope scope,
			String sourceIp) {
		String code = breakglassCredentials
				.issueOfflineCodes(identity, List.of(principal), null, null, 1, null, "admin").block().rawCodes()
				.get(0);
		String nodeId = nodes.findByName(scope.nodeName()).block().id().toString();
		var resolution = outerLeg(gateway).resolveBreakglassCode(
				ResolveBreakglassCodeRequest.newBuilder().setCode(code).setSourceIp(sourceIp).setNodeId(nodeId).build())
				.getResolution();
		assertThat(resolution.getIdentity().getResolved()).isTrue();
		AuthorizeRequest request = AuthorizeRequest.newBuilder().setIdentity(identity).setNodeId(nodeId)
				.setRequestedPrincipal(principal).setSourceIp(sourceIp).setSessionId(UUID.randomUUID().toString())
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
