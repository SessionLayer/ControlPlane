package io.sessionlayer.controlplane.authz;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.breakglass.BreakglassProperties;
import io.sessionlayer.controlplane.breakglass.BreakglassTokenService;
import io.sessionlayer.controlplane.ca.CaRotationService;
import io.sessionlayer.controlplane.data.config.BreakglassPolicy;
import io.sessionlayer.controlplane.data.config.BreakglassPolicyRepository;
import io.sessionlayer.controlplane.data.config.DpRule;
import io.sessionlayer.controlplane.data.config.DpRuleRepository;
import io.sessionlayer.controlplane.data.config.OperatorSettingsRepository;
import io.sessionlayer.controlplane.data.config.PolicyEpochRepository;
import io.sessionlayer.controlplane.data.config.SessionLimitPolicy;
import io.sessionlayer.controlplane.data.config.SessionLimitPolicyRepository;
import io.sessionlayer.controlplane.data.runtime.AccessLock;
import io.sessionlayer.controlplane.data.runtime.AccessLockRepository;
import io.sessionlayer.controlplane.data.runtime.BreakglassActivation;
import io.sessionlayer.controlplane.data.runtime.BreakglassActivationRepository;
import io.sessionlayer.controlplane.data.runtime.BreakglassToken;
import io.sessionlayer.controlplane.data.runtime.GatewayIdentity;
import io.sessionlayer.controlplane.data.runtime.GatewayIdentityRepository;
import io.sessionlayer.controlplane.data.runtime.JitRequest;
import io.sessionlayer.controlplane.data.runtime.Node;
import io.sessionlayer.controlplane.data.runtime.NodeHostKeyRepository;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.data.runtime.PresenceRepository;
import io.sessionlayer.controlplane.data.runtime.SessionLease;
import io.sessionlayer.controlplane.data.runtime.SessionLeaseRepository;
import io.sessionlayer.controlplane.data.runtime.SshSession;
import io.sessionlayer.controlplane.data.runtime.SshSessionRepository;
import io.sessionlayer.controlplane.gateway.SessionSigningTokenService;
import io.sessionlayer.controlplane.ha.PresenceFreshness;
import io.sessionlayer.controlplane.jit.JitLifecycleService;
import io.sessionlayer.controlplane.observability.SloMetrics;
import io.sessionlayer.controlplane.recording.RecordingTokenService;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

@Service
public class ConnectAuthorizationService {

	private static final Logger LOG = LoggerFactory.getLogger(ConnectAuthorizationService.class);
	private static final String DECISION_ACTION = "authz.decision";
	private static final String MODEL_STANDING = "standing";
	private static final String MODEL_JIT = "jit";
	private static final String MODEL_BREAKGLASS = "breakglass";

	private final NodeRepository nodes;
	private final NodeHostKeyRepository hostKeys;
	private final CaRotationService caRotation;
	private final DpRuleRepository dpRules;
	private final AccessLockRepository accessLocks;
	private final PolicyEpochRepository policyEpochs;
	private final GatewayIdentityRepository gatewayIdentities;
	private final SshSessionRepository sshSessions;
	private final SessionLeaseRepository sessionLeases;
	private final SessionLimitPolicyRepository sessionLimitPolicies;
	private final OperatorSettingsRepository operatorSettings;
	private final PolicyEngine engine;
	private final GroupMembershipSource groupMembership;
	private final DecisionContextSigner signer;
	private final SessionSigningTokenService tokens;
	private final RecordingTokenService recordingTokens;
	private final JitLifecycleService jit;
	private final BreakglassTokenService breakglassTokens;
	private final BreakglassActivationRepository breakglassActivations;
	private final BreakglassPolicyRepository breakglassPolicies;
	private final BreakglassProperties breakglassProperties;
	private final AuditEventStore audit;
	private final AuthzProperties properties;
	private final PresenceRepository presence;
	private final PresenceFreshness presenceFreshness;
	private final SloMetrics metrics;
	private final ObjectMapper objectMapper;
	private final TransactionalOperator tx;
	private final DatabaseClient db;
	private final IdentityMatching identities;

	public ConnectAuthorizationService(NodeRepository nodes, NodeHostKeyRepository hostKeys,
			CaRotationService caRotation, DpRuleRepository dpRules, AccessLockRepository accessLocks,
			PolicyEpochRepository policyEpochs, GatewayIdentityRepository gatewayIdentities,
			SshSessionRepository sshSessions, SessionLeaseRepository sessionLeases,
			SessionLimitPolicyRepository sessionLimitPolicies, OperatorSettingsRepository operatorSettings,
			PolicyEngine engine, GroupMembershipSource groupMembership, DecisionContextSigner signer,
			SessionSigningTokenService tokens, RecordingTokenService recordingTokens, JitLifecycleService jit,
			BreakglassTokenService breakglassTokens, BreakglassActivationRepository breakglassActivations,
			BreakglassPolicyRepository breakglassPolicies, BreakglassProperties breakglassProperties,
			AuditEventStore audit, AuthzProperties properties, PresenceRepository presence,
			PresenceFreshness presenceFreshness, SloMetrics metrics, ObjectMapper objectMapper,
			TransactionalOperator tx, DatabaseClient db, IdentityMatching identities) {
		this.nodes = nodes;
		this.hostKeys = hostKeys;
		this.caRotation = caRotation;
		this.dpRules = dpRules;
		this.accessLocks = accessLocks;
		this.policyEpochs = policyEpochs;
		this.gatewayIdentities = gatewayIdentities;
		this.sshSessions = sshSessions;
		this.sessionLeases = sessionLeases;
		this.sessionLimitPolicies = sessionLimitPolicies;
		this.operatorSettings = operatorSettings;
		this.engine = engine;
		this.groupMembership = groupMembership;
		this.signer = signer;
		this.tokens = tokens;
		this.recordingTokens = recordingTokens;
		this.jit = jit;
		this.breakglassTokens = breakglassTokens;
		this.breakglassActivations = breakglassActivations;
		this.breakglassPolicies = breakglassPolicies;
		this.breakglassProperties = breakglassProperties;
		this.audit = audit;
		this.properties = properties;
		this.presence = presence;
		this.presenceFreshness = presenceFreshness;
		this.metrics = metrics;
		this.objectMapper = objectMapper;
		this.tx = tx;
		this.db = db;
		this.identities = identities;
	}

	/**
	 * Takes no group list: the identity's groups are resolved here from the CP's
	 * own snapshot ({@link GroupMembershipSource}). Groups a Gateway sends are not
	 * an input, so a Gateway can neither earn a group allow nor dodge a group deny,
	 * lock or limit by what it claims.
	 */
	public Mono<ConnectDecision> authorize(UUID callerGatewayId, String presentedFingerprint, String rawIdentity,
			UUID nodeId, String nodeName, String requestedPrincipal, String sourceIp, UUID sessionId,
			String breakglassToken, List<String> credentialPrincipals) {
		boolean hasName = !isBlank(nodeName);
		if (callerGatewayId == null || sessionId == null || isBlank(rawIdentity) || isBlank(requestedPrincipal)
				|| (!hasName && nodeId == null)) {
			return denyMissingInput(callerGatewayId, rawIdentity, nodeId, sourceIp);
		}
		// Every outer-leg source (device flow, pin, OTP, user certificate, break-glass)
		// converges here, so an identity that could pass for another, or a malformed
		// service-account principal, is refused before it is folded into someone's.
		String refusal = identities.refusal(rawIdentity, true);
		if (refusal != null) {
			return auditDeny(callerGatewayId, rawIdentity, nodeId, sourceIp,
					DataPlaneDecision.deny(DataPlaneDecision.Reason.NO_MATCHING_ALLOW, null, null), refusal, null, null)
					.thenReturn(ConnectDecision.denied());
		}
		// One spelling per principal from here on: leases, session rows and audit are
		// keyed by it, so a case variant cannot open a second session-limit bucket.
		String identity = identities.canonical(rawIdentity);
		Mono<Node> resolved = hasName ? nodes.findByName(nodeName) : nodes.findById(nodeId);
		// The caller Gateway is a first-class lockable principal, so EVERY connect
		// decision is gated on the same active-status + fingerprint pin the sign path
		// enforces (requireActiveGateway), BEFORE any RBAC eval, break-glass/JIT
		// consumption, or state write. A locked or superseded-cert Gateway is refused
		// on Authorize too (else its still-valid cert stays an RBAC oracle and can
		// consume break-glass tokens / flip JIT grants).
		return requireActiveGateway(callerGatewayId, presentedFingerprint)
				.flatMap(
						gw -> resolved
								.flatMap(node -> decide(callerGatewayId, identity, node, requestedPrincipal, sourceIp,
										sessionId, breakglassToken, credentialPrincipals))
								.switchIfEmpty(auditDeny(callerGatewayId, identity, nodeId, sourceIp,
										DataPlaneDecision.deny(DataPlaneDecision.Reason.NO_MATCHING_ALLOW, null, null),
										"node_unknown", null, null).thenReturn(ConnectDecision.denied())))
				.switchIfEmpty(auditDeny(callerGatewayId, identity, nodeId, sourceIp,
						DataPlaneDecision.deny(DataPlaneDecision.Reason.NO_MATCHING_ALLOW, null, null),
						"gateway_not_authorized", null, null).thenReturn(ConnectDecision.denied()))
				.onErrorResume(failure -> {
					LOG.warn("connect authorization failed closed: {}", failure.toString());
					return auditError(callerGatewayId, identity, nodeId, sourceIp).thenReturn(ConnectDecision.denied());
				});
	}

	private Mono<GatewayIdentity> requireActiveGateway(UUID callerGatewayId, String presentedFingerprint) {
		if (callerGatewayId == null || presentedFingerprint == null) {
			return Mono.empty();
		}
		return gatewayIdentities.findById(callerGatewayId).flatMap(gw -> {
			boolean active = "active".equals(gw.status());
			boolean pinned = presentedFingerprint.equals(gw.fingerprint())
					|| presentedFingerprint.equals(gw.prevFingerprint());
			return active && pinned ? Mono.just(gw) : Mono.<GatewayIdentity>empty();
		});
	}

	private Mono<ConnectDecision> decide(UUID callerGatewayId, String identity, Node node, String requestedPrincipal,
			String sourceIp, UUID sessionId, String breakglassToken, List<String> credentialPrincipals) {
		if (!"active".equals(node.status())) {
			return auditDeny(callerGatewayId, identity, node.id(), sourceIp,
					DataPlaneDecision.deny(DataPlaneDecision.Reason.NO_MATCHING_ALLOW, null, null),
					"node_" + node.status(), null, null).thenReturn(ConnectDecision.denied());
		}
		// The outer-leg credential's own login scope, applied FIRST and deny-only: it
		// can never widen a decision, so it costs nothing to evaluate before grants,
		// JIT and break-glass - and a scoped credential stays scoped even on a
		// break-glass connect. The Gateway applies the same reduction locally before
		// it ever calls here; sending the scope is what makes the refusal reach the
		// decision log, which is the whole point. The caller still sees only the
		// generic deny.
		if (outsideCredentialScope(credentialPrincipals, requestedPrincipal)) {
			return auditDeny(callerGatewayId, identity, node.id(), sourceIp,
					DataPlaneDecision.deny(DataPlaneDecision.Reason.PRINCIPAL_NOT_ALLOWED, null, null),
					"credential_principal_scope", null, null).thenReturn(ConnectDecision.denied());
		}
		Mono<Long> epochMono = policyEpochs.findSingleton().map(e -> e.epoch()).defaultIfEmpty(0L);
		Mono<String> gwNameMono = gatewayIdentities.findById(callerGatewayId).map(g -> g.name())
				.defaultIfEmpty("unknown");
		Mono<GroupMembership> membershipMono = groupMembership.membership(identity, Instant.now());

		// Read grants first, THEN locks, so the lock set is observed at a snapshot no
		// earlier than the grant set: a concurrently-added deny/lock is never missed
		// while an allow from the same edit is honored - deny stays dominant.
		return dpRules.findAll().collectList().flatMap(grants -> accessLocks.findAll().collectList()
				.flatMap(locks -> Mono.zip(epochMono, gwNameMono, membershipMono).flatMap(meta -> {
					long epoch = meta.getT1();
					String gatewayName = meta.getT2();
					Instant now = Instant.now();
					AuthorizationRequest request = new AuthorizationRequest(identity, meta.getT3(), node.id(),
							labelsOf(node.resolvedLabels()), sourceIp, requestedPrincipal);

					if (!isBlank(breakglassToken)) {
						// Break-glass is IdP-independent (D15): unknown membership does not
						// satisfy a group lock on this path; the last-known groups still do.
						return breakglass(callerGatewayId, node, gatewayName,
								request.withMembership(request.membership().lastKnownOnly()), sessionId,
								breakglassToken, locks, epoch, now);
					}

					return jit.findUsableGrant(identity, node.id(), requestedPrincipal, now).map(java.util.Optional::of)
							.defaultIfEmpty(java.util.Optional.empty())
							.flatMap(usable -> resolveDecision(callerGatewayId, node, gatewayName, request, sessionId,
									grants, locks, usable.orElse(null), epoch, now));
				})));
	}

	private Mono<ConnectDecision> resolveDecision(UUID callerGatewayId, Node node, String gatewayName,
			AuthorizationRequest request, UUID sessionId, List<DpRule> grants, Collection<AccessLock> locks,
			JitRequest grant, long epoch, Instant now) {
		DpRule jitRule = grant == null ? null : syntheticJitRule(grant, request.identity(), now);
		List<DpRule> augmented = jitRule == null ? grants : withJitRule(grants, jitRule);
		// THE security decision: one evaluate() over standing ∪ JIT (or over
		// standing alone when no usable grant exists). Lock-wins/deny-overrides are
		// checked before the principal/allow logic inside the engine, so they are
		// terminal regardless of whether the JIT rule is present - deny/Lock beat JIT
		// unconditionally, by construction, not by a guard here.
		DataPlaneDecision union = engine.evaluate(request, augmented, locks, now);
		if (!union.allowed()) {
			String note = jitRule == null ? null : "jit";
			String model = jitRule == null ? MODEL_STANDING : MODEL_JIT;
			UUID correlation = jitRule == null ? null : grant.id();
			boolean unknownMembershipDenied = unknownMembershipDenied(request, augmented, locks, union, now);
			if (unknownMembershipDenied) {
				metrics.recordGroupMembershipUnknownDenied(
						union.reason() == DataPlaneDecision.Reason.LOCKED ? "lock" : "rule");
			}
			return auditDeny(callerGatewayId, request.identity(), node.id(), request.sourceIp(), union, note, model,
					correlation, membershipDetail(request.membership(), unknownMembershipDenied))
					.thenReturn(ConnectDecision.denied());
		}
		if (jitRule == null) {
			return emitAllow(callerGatewayId, node, gatewayName, request, sessionId, union.sortedLogins(),
					union.sortedCapabilities(), union.matchedRuleId(), union.matchedRuleName(), MODEL_STANDING, null,
					null, union.grantTtlSeconds(), epoch, now);
		}

		// Attribution ONLY - this never gates the security decision above,
		// which is already final. A second, pure, in-memory evaluate() over standing
		// alone (cheap - no I/O) tells us whether the grant actually changed THIS
		// connect's outcome. allowedLogins can't differ between the two calls here:
		// union.allowed() already proved the requested login is in scope, and the
		// synthetic rule's principal is always exactly the requested one
		// (findUsableGrant filters on it) - so if standing alone also allows it,
		// standing's own allowedLogins already contained it. Only the capability set
		// (gated per grant, per the engine's own algebra) can differ.
		DataPlaneDecision standingAlone = engine.evaluate(request, grants, locks, now);
		boolean loadBearing = !standingAlone.allowed()
				|| !standingAlone.sortedCapabilities().equals(union.sortedCapabilities());
		if (!loadBearing) {
			return emitAllow(callerGatewayId, node, gatewayName, request, sessionId, standingAlone.sortedLogins(),
					standingAlone.sortedCapabilities(), standingAlone.matchedRuleId(), standingAlone.matchedRuleName(),
					MODEL_STANDING, null, null, standingAlone.grantTtlSeconds(), epoch, now);
		}
		// The grant was load-bearing: consume it (APPROVED → ACTIVE, idempotent) and
		// audit the real union outcome. matchedRuleId snapshots a REAL config.dp_rule
		// row only (runtime.ssh_session carries no FK there) - the synthetic rule is
		// in-memory-only and never persisted, so when it IS the representative (no
		// standing rule also contributed), record null rather than a dangling id; the
		// jitRequestId column already carries the provenance.
		boolean representativeIsSynthetic = jitRule.id().equals(union.matchedRuleId());
		UUID matchedRuleId = representativeIsSynthetic ? null : union.matchedRuleId();
		return jit.markActive(grant)
				.then(emitAllow(callerGatewayId, node, gatewayName, request, sessionId, union.sortedLogins(),
						union.sortedCapabilities(), matchedRuleId, union.matchedRuleName(), MODEL_JIT, grant.id(), null,
						union.grantTtlSeconds(), epoch, now));
	}

	/**
	 * Whether this deny exists only because membership was unknown: the same
	 * evaluation over the last-known groups alone would not reach the same deny
	 * rule or lock. Pure and in-memory, like the JIT attribution above; it never
	 * changes the decision, only what the decision log says about it.
	 */
	private boolean unknownMembershipDenied(AuthorizationRequest request, List<DpRule> grants,
			Collection<AccessLock> locks, DataPlaneDecision denied, Instant now) {
		if (!request.membership().restrictUnknown() || (denied.reason() != DataPlaneDecision.Reason.LOCKED
				&& denied.reason() != DataPlaneDecision.Reason.EXPLICIT_DENY)) {
			return false;
		}
		DataPlaneDecision lastKnown = engine.evaluate(request.withMembership(request.membership().lastKnownOnly()),
				grants, locks, now);
		return lastKnown.reason() != denied.reason()
				|| !Objects.equals(lastKnown.matchedRuleId(), denied.matchedRuleId());
	}

	/**
	 * Break-glass reads only the last-known groups (D15: it must not depend on the
	 * IdP), so unknown membership never satisfies a group lock on that path. When
	 * that happens the record says so, for the mandatory review of the activation.
	 */
	private static Map<String, String> breakglassMembershipDetail(GroupMembership membership) {
		Map<String, String> detail = new HashMap<>();
		detail.put("group_membership", membership.label());
		if (membership.unknown()) {
			detail.put("group_membership_unknown_ignored", "true");
		}
		return detail;
	}

	private static Map<String, String> membershipDetail(GroupMembership membership, boolean unknownMembershipDenied) {
		Map<String, String> detail = new HashMap<>();
		detail.put("group_membership", membership.label());
		if (unknownMembershipDenied) {
			detail.put("group_membership_unknown_deny", "true");
		}
		return detail;
	}

	private static List<DpRule> withJitRule(List<DpRule> grants, DpRule jitRule) {
		List<DpRule> augmented = new ArrayList<>(grants);
		augmented.add(jitRule);
		return augmented;
	}

	private DpRule syntheticJitRule(JitRequest grant, String identity, Instant now) {
		ObjectNode identitySelector = objectMapper.createObjectNode();
		ArrayNode grantee = identitySelector.putArray("identities");
		grantee.add(identity);
		int ttl = remainingSeconds(grant.grantExpiresAt(), now);
		return DpRule.create("jit:" + nullSafe(grant.jitPolicyName()), identitySelector, null, null,
				List.of(grant.principal()), ttl, grant.capabilities() == null ? List.of() : grant.capabilities(),
				"allow", "jit");
	}

	private Mono<ConnectDecision> breakglass(UUID callerGatewayId, Node node, String gatewayName,
			AuthorizationRequest request, UUID sessionId, String breakglassToken, Collection<AccessLock> locks,
			long epoch, Instant now) {
		return breakglassTokens
				.consume(breakglassToken, callerGatewayId, request.identity(), node.id(), request.sourceIp())
				.flatMap(token -> onValidBreakglass(callerGatewayId, node, gatewayName, request, sessionId, token,
						locks, epoch, now))
				.switchIfEmpty(auditDeny(callerGatewayId, request.identity(), node.id(), request.sourceIp(),
						DataPlaneDecision.deny(DataPlaneDecision.Reason.EVALUATION_ERROR, null, null),
						"breakglass_token_invalid", MODEL_BREAKGLASS, null).thenReturn(ConnectDecision.denied()));
	}

	private Mono<ConnectDecision> onValidBreakglass(UUID callerGatewayId, Node node, String gatewayName,
			AuthorizationRequest request, UUID sessionId, BreakglassToken token, Collection<AccessLock> locks,
			long epoch, Instant now) {
		// A valid token is a genuine break-glass event: create the activation + raise
		// the high-priority alert UNCONDITIONALLY, BEFORE the allow/deny decision, so
		// a locked target still leaves a durable, reviewable record.
		return firstBreakglassPolicy().flatMap(policyOpt -> {
			BreakglassPolicy policy = policyOpt.orElse(null);
			BreakglassActivation activation = BreakglassActivation.activate(request.identity(),
					request.requestedPrincipal(), "break-glass", "audit:breakglass.activated",
					policy == null ? null : policy.id(), policy == null ? null : policy.name(), request.sourceIp(),
					node.id(), "breakglass_token:" + token.id(), now);
			Mono<BreakglassActivation> persisted = tx.transactional(breakglassActivations.save(activation)
					.flatMap(saved -> audit
							.record(AuditRecord
									.builder(request.identity(), request.requestedPrincipal(), "breakglass.activation",
											"success")
									.session(sessionId).node(node.id())
									.detail(activationDetail(saved, request.membership()))
									.sourceIp(auditableIp(request.sourceIp())).accessModel(MODEL_BREAKGLASS)
									.nodeLabels(labelsOf(node.resolvedLabels())).correlationId(saved.id()).build())
							.thenReturn(saved)));
			// The high-priority alert already fired at authentication (ResolveBreakglass*),
			// so this path does NOT re-alert; the persisted activation is the durable,
			// mandatory-review compensating control.
			return persisted.flatMap(saved -> decideBreakglass(callerGatewayId, node, gatewayName, request, sessionId,
					token, saved, locks, epoch, now));
		});
	}

	private Mono<ConnectDecision> decideBreakglass(UUID callerGatewayId, Node node, String gatewayName,
			AuthorizationRequest request, UUID sessionId, BreakglassToken token, BreakglassActivation activation,
			Collection<AccessLock> locks, long epoch, Instant now) {
		String principal = request.requestedPrincipal();
		boolean principalAllowed = token.allowedPrincipals() != null && token.allowedPrincipals().contains(principal);
		AccessLock lock = firstMatchingLock(request, Set.of(principal), locks, now);
		if (!principalAllowed || lock != null) {
			DataPlaneDecision.Reason reason = lock != null
					? DataPlaneDecision.Reason.LOCKED
					: DataPlaneDecision.Reason.PRINCIPAL_NOT_ALLOWED;
			return auditDeny(callerGatewayId, request.identity(), node.id(), request.sourceIp(),
					DataPlaneDecision.deny(reason, lock == null ? null : lock.id(), lock == null ? null : "lock"),
					"breakglass", MODEL_BREAKGLASS, activation.id(), breakglassMembershipDetail(request.membership()))
					.thenReturn(ConnectDecision.denied());
		}
		int grantTtlSeconds = (int) Math.min(breakglassProperties.getGrantTtl().toSeconds(), Integer.MAX_VALUE);
		return emitAllow(callerGatewayId, node, gatewayName, request, sessionId, List.of(principal),
				Capabilities.DEFAULT.stream().sorted().toList(), null, "breakglass", MODEL_BREAKGLASS, null,
				activation.id(), grantTtlSeconds, epoch, now);
	}

	private Mono<java.util.Optional<BreakglassPolicy>> firstBreakglassPolicy() {
		return breakglassPolicies.findAll().sort((a, b) -> a.name().compareTo(b.name())).next()
				.map(java.util.Optional::of).defaultIfEmpty(java.util.Optional.empty());
	}

	private Mono<ConnectDecision> emitAllow(UUID callerGatewayId, Node node, String gatewayName,
			AuthorizationRequest request, UUID sessionId, List<String> logins, List<String> capabilities,
			UUID matchedRuleId, String matchedRuleName, String accessModel, UUID jitRequestId,
			UUID breakglassActivationId, int grantTtlSeconds, long epoch, Instant now) {
		Mono<SessionCeilings> ceilings = MODEL_BREAKGLASS.equals(accessModel)
				? breakglassCeilings()
				: resolveSessionCeilings(request.identity(), request.membership());
		return ceilings.flatMap(resolved -> emitAllowWithCeilings(callerGatewayId, node, gatewayName, request,
				sessionId, logins, capabilities, matchedRuleId, matchedRuleName, accessModel, jitRequestId,
				breakglassActivationId, grantTtlSeconds, epoch, now, resolved));
	}

	private Mono<ConnectDecision> emitAllowWithCeilings(UUID callerGatewayId, Node node, String gatewayName,
			AuthorizationRequest request, UUID sessionId, List<String> logins, List<String> capabilities,
			UUID matchedRuleId, String matchedRuleName, String accessModel, UUID jitRequestId,
			UUID breakglassActivationId, int grantTtlSeconds, long epoch, Instant now, SessionCeilings ceilings) {
		String identity = request.identity();
		String requestedPrincipal = request.requestedPrincipal();
		String sourceIp = request.sourceIp();
		int ttlSeconds = effectiveGrantTtl(grantTtlSeconds);
		// identity/groups/node-labels are signed into the context so the Gateway
		// matches identity/group/label locks against trusted data; the access model is
		// signed too, so the Gateway forces strict recording for break-glass and picks
		// the per-model mid-session-expiry behaviour.
		// The signed groups are the CP's last-known ones, never the Gateway's. Unknown
		// membership is covered on the lock feed, where a group lock names the live
		// identities whose membership is unknown (see GroupLockExpansion).
		List<String> identityGroups = request.membership().sortedRestrictiveGroups();
		List<String> nodeLabels = sortedLabelStrings(node.resolvedLabels());

		return resolveNodeConnection(node).flatMap(nodeConnection -> {
			// The ssh_session read-then-upsert, the lease probe/acquire, the cap gate, the
			// tokens, and the allow audit are ALL one transaction (mirrors
			// SessionLifecycleService.endSession's read-inside-the-tx shape) - a lost
			// @Version race on a genuinely concurrent re-Authorize of the SAME session_id
			// surfaces as an OptimisticLockingFailureException, which the outer
			// onErrorResume in authorize() already fails closed on. The session row is
			// read first because the context carries its anchored deadline, so the
			// context is signed inside the transaction: the deadline it carries is the one
			// this transaction persists, or the transaction fails and nothing is returned.
			Mono<ConnectDecision> body = sshSessions.findById(sessionId).map(java.util.Optional::of)
					.defaultIfEmpty(java.util.Optional.empty()).flatMap(existing -> {
						Instant deadline = existing.isPresent()
								? existing.get().sessionDeadline()
								: firstSessionDeadline(now, ceilings);
						if (deadline != null && !now.isBefore(deadline)) {
							return denySessionDeadline(callerGatewayId, request, node.id(), sessionId, accessModel,
									deadline);
						}
						Instant grantExpiry = boundedBy(now.plusSeconds(ttlSeconds), deadline);
						SshSession session = existing
								.map(row -> row.reauthorized(identity, node.id(), node.name(), requestedPrincipal,
										callerGatewayId, gatewayName, accessModel, capabilities, matchedRuleId,
										matchedRuleName, jitRequestId, breakglassActivationId, epoch, grantExpiry))
								.orElseGet(() -> new SshSession(sessionId, identity, node.id(), node.name(),
										requestedPrincipal, callerGatewayId, gatewayName, accessModel, capabilities,
										matchedRuleId, matchedRuleName, jitRequestId, breakglassActivationId, epoch,
										grantExpiry, deadline, now, null, null, null, null, null));
						DecisionContext context = new DecisionContext(node.id(), node.name(), logins, capabilities,
								requestedPrincipal, grantExpiry, epoch, properties.getDecisionTtl(), callerGatewayId,
								sessionId, sourceIp, now, identity, identityGroups, nodeLabels, accessModel,
								ceilings.idleTimeoutSeconds(), deadline);
						return signer.sign(context).flatMap(signed -> {
							Map<String, String> detail = new HashMap<>();
							detail.put("matched_rule", nullSafe(matchedRuleName));
							detail.put("principal", requestedPrincipal);
							detail.put("access_model", accessModel);
							detail.put("policy_epoch", Long.toString(epoch));
							detail.put("group_membership", request.membership().label());
							if (MODEL_BREAKGLASS.equals(accessModel) && request.membership().unknown()) {
								detail.put("group_membership_unknown_ignored", "true");
							}
							if (ceilings.unknownMembershipLimited()) {
								detail.put("group_membership_unknown_limit", "true");
							}
							AuditRecord auditRecord = AuditRecord
									.builder(callerGatewayId.toString(), identity, DECISION_ACTION, "success")
									.session(sessionId).node(node.id()).detail(detail).sourceIp(auditableIp(sourceIp))
									.accessModel(accessModel).capabilities(capabilities)
									.nodeLabels(labelsOf(node.resolvedLabels())).correlationId(session.correlationId())
									.build();
							ConnectDecision.TraceInfo trace = new ConnectDecision.TraceInfo(accessModel, node.id(),
									session.correlationId());
							boolean leased = !MODEL_BREAKGLASS.equals(accessModel);
							// Try to refresh THIS session_id's own live lease in
							// place FIRST - a plain UPDATE, a harmless no-op for a fresh session or a
							// break-glass one (which never holds a lease). A hit means this is a
							// mid-session re-Authorize of an already-counted session: skip the cap gate
							// entirely (a re-auth at cap must never deny itself) and go straight to
							// mint. A miss (first Authorize, break-glass, or a self-heal after a reaped
							// lease) falls through to the ordinary count-then-acquire cap gate,
							// unchanged. Both outcomes resolve from the SAME statement's row count, all
							// inside one tx - no separate check-then-act race.
							Mono<Integer> reauthorizeProbe = leased
									? sessionLeases.reauthorizeBySessionId(sessionId, grantExpiry)
									: Mono.just(0);
							return reauthorizeProbe.flatMap(refreshedRows -> {
								boolean reauthorizedInPlace = refreshedRows > 0;
								Mono<Void> leaseWrite = !leased || reauthorizedInPlace
										? Mono.empty()
										: sessionLeases.save(SessionLease.acquire(identity, sessionId, gatewayName, now,
												grantExpiry)).then();
								Mono<ConnectDecision> mint = sshSessions.save(session).then(leaseWrite)
										.then(tokens.mint(callerGatewayId, sessionId, node.id(), requestedPrincipal,
												capabilities, sourceIp))
										.flatMap(sessionToken -> recordingTokens
												.mint(callerGatewayId, sessionId, node.id(), requestedPrincipal,
														sourceIp)
												.flatMap(recordingToken -> audit.record(auditRecord)
														.thenReturn(ConnectDecision.allow(signed, sessionToken,
																recordingToken, nodeConnection, trace))));
								return reauthorizedInPlace
										? mint
										: enforceConcurrencyLimit(callerGatewayId, request, node, accessModel, now,
												mint);
							});
						});
					});
			return tx.transactional(body);
		});
	}

	/**
	 * The hard end of a session at its first allow: that instant plus the resolved
	 * maximum duration. Null (signed as 0) when no maximum applies. It is computed
	 * once, persisted with the session, and carried unchanged by every
	 * re-authorization, so neither elapsed time, a longer grant nor a policy edit
	 * can move it.
	 */
	private static Instant firstSessionDeadline(Instant firstAllow, SessionCeilings ceilings) {
		return ceilings.maxSessionSeconds() == null ? null : firstAllow.plusSeconds(ceilings.maxSessionSeconds());
	}

	// grant_expiry never outlives the session's hard end (authz.proto).
	private static Instant boundedBy(Instant grantExpiry, Instant deadline) {
		return deadline != null && deadline.isBefore(grantExpiry) ? deadline : grantExpiry;
	}

	// A session at or past its hard end gets no new allow: the CP never signs a
	// grant that is already over. The Gateway ends the session at the deadline
	// whatever it is told, so this refuses the channel a re-authorize would open;
	// the caller sees the generic deny.
	private Mono<ConnectDecision> denySessionDeadline(UUID callerGatewayId, AuthorizationRequest request, UUID nodeId,
			UUID sessionId, String accessModel, Instant deadline) {
		Map<String, String> detail = new HashMap<>();
		detail.put("reason", "SESSION_DEADLINE");
		detail.put("note", "session_deadline_passed");
		detail.put("session_deadline", deadline.toString());
		if (request.sourceIp() != null) {
			detail.put("source_ip", request.sourceIp());
		}
		return bestEffortAudit(AuditRecord
				.builder(actor(callerGatewayId), request.identity(), DECISION_ACTION, "denied").session(sessionId)
				.node(nodeId).detail(detail).sourceIp(auditableIp(request.sourceIp())).accessModel(accessModel).build())
				.thenReturn(ConnectDecision.denied());
	}

	private Mono<ConnectDecision> enforceConcurrencyLimit(UUID callerGatewayId, AuthorizationRequest request, Node node,
			String accessModel, Instant now, Mono<ConnectDecision> mint) {
		if (MODEL_BREAKGLASS.equals(accessModel)) {
			return mint;
		}
		return resolveConcurrencyLimit(request.identity(), request.membership()).flatMap(limit -> limit <= 0
				? mint
				: lockIdentity(request.identity()).then(sessionLeases.countLiveByIdentity(request.identity(), now))
						.flatMap(active -> active >= limit
								? denyConcurrencyLimit(callerGatewayId, request, node.id(), accessModel, active, limit)
								: mint))
				.switchIfEmpty(mint);
	}

	// Serialize concurrent Authorizes for one identity within their allow
	// transactions
	// (Postgres xact advisory lock, same connection as the tx; auto-released at
	// commit/rollback). Consistent lock order everywhere: per-identity BEFORE the
	// audit
	// chain lock, so it cannot deadlock with the audit-append lock. A hashtext()
	// collision between two DIFFERENT identities only makes them share this lock -
	// harmless extra serialization; the count itself filters by exact identity
	// text.
	private Mono<Void> lockIdentity(String identity) {
		return db.sql("SELECT pg_advisory_xact_lock(hashtext(:identity))").bind("identity", identity).fetch()
				.rowsUpdated().then();
	}

	// A session-limit policy restricts, so it selects like a deny: on the
	// last-known groups, and on any group when membership is unknown under the
	// deny policy.
	private Mono<Integer> resolveConcurrencyLimit(String identity, GroupMembership membership) {
		return sessionLimitPolicies.findAll()
				.filter(policy -> policy.maxConcurrentSessions() != null && Selectors
						.restrictiveSubjectMatches(policy.identitySelector(), identity, membership, identities))
				.map(policy -> policy.maxConcurrentSessions()).reduce(Math::min)
				.switchIfEmpty(operatorSettings.findSingleton()
						.flatMap(settings -> Mono.justOrEmpty(settings.defaultMaxConcurrentSessions())));
	}

	/**
	 * @param unknownMembershipLimited
	 *            a session-limit policy selects this identity only because its
	 *            group membership is unknown; recorded on the allow so an operator
	 *            can tell a tightened session from an ordinary one
	 */
	private record SessionCeilings(Integer maxSessionSeconds, Integer idleTimeoutSeconds,
			boolean unknownMembershipLimited) {
		static final SessionCeilings NONE = new SessionCeilings(null, null, false);
	}

	// FR-SESS-3 exempts break-glass from the concurrency cap only, and emergency
	// access is never shaped by a per-identity policy. It is not exempt from the
	// cluster bounds: a break-glass session gets the operator default deadline and
	// the operator default idle timeout, so an abandoned emergency shell ends like
	// any other.
	private Mono<SessionCeilings> breakglassCeilings() {
		return operatorSettings.findSingleton()
				.map(settings -> new SessionCeilings(positiveOrNull(settings.defaultMaxSessionSeconds()),
						positiveOrNull(settings.defaultIdleTimeoutSeconds()), false))
				.defaultIfEmpty(SessionCeilings.NONE);
	}

	private Mono<SessionCeilings> resolveSessionCeilings(String identity, GroupMembership membership) {
		GroupMembership lastKnown = membership.lastKnownOnly();
		return sessionLimitPolicies.findAll().collectList().flatMap(policies -> {
			List<SessionLimitPolicy> matching = policies.stream().filter(policy -> Selectors
					.restrictiveSubjectMatches(policy.identitySelector(), identity, membership, identities)).toList();
			boolean unknownLimited = membership.restrictUnknown() && matching.stream().anyMatch(policy -> !Selectors
					.restrictiveSubjectMatches(policy.identitySelector(), identity, lastKnown, identities));
			Integer duration = mostRestrictive(matching, SessionLimitPolicy::maxSessionSeconds);
			Integer idle = mostRestrictive(matching, SessionLimitPolicy::idleTimeoutSeconds);
			if (duration != null && idle != null) {
				return Mono.just(new SessionCeilings(duration, idle, unknownLimited));
			}
			return operatorSettings.findSingleton()
					.map(settings -> new SessionCeilings(
							duration != null ? duration : positiveOrNull(settings.defaultMaxSessionSeconds()),
							idle != null ? idle : positiveOrNull(settings.defaultIdleTimeoutSeconds()), unknownLimited))
					.defaultIfEmpty(new SessionCeilings(duration, idle, unknownLimited));
		});
	}

	private static Integer mostRestrictive(List<SessionLimitPolicy> policies,
			java.util.function.Function<SessionLimitPolicy, Integer> knob) {
		return policies.stream().map(knob).filter(value -> value != null && value > 0).min(Integer::compare)
				.orElse(null);
	}

	private static Integer positiveOrNull(Integer value) {
		return value == null || value <= 0 ? null : value;
	}

	private Mono<ConnectDecision> denyConcurrencyLimit(UUID callerGatewayId, AuthorizationRequest request, UUID nodeId,
			String accessModel, long active, int limit) {
		metrics.recordSessionLimitDenied(accessModel);
		GroupMembership membership = request.membership();
		// Would the last-known groups alone have imposed a limit this count breaks?
		// If not, unknown membership is what denied the connect.
		Mono<Boolean> unknownCaused = membership.restrictUnknown()
				? resolveConcurrencyLimit(request.identity(), membership.lastKnownOnly())
						.map(lastKnownLimit -> lastKnownLimit <= 0 || active < lastKnownLimit).defaultIfEmpty(true)
				: Mono.just(false);
		return unknownCaused.flatMap(unknownMembershipDenied -> {
			if (unknownMembershipDenied) {
				metrics.recordGroupMembershipUnknownDenied("session_limit");
			}
			Map<String, String> detail = membershipDetail(membership, unknownMembershipDenied);
			detail.put("reason", "CONCURRENT_SESSION_LIMIT");
			detail.put("note", "concurrent_session_limit");
			detail.put("active_sessions", Long.toString(active));
			detail.put("limit", Integer.toString(limit));
			if (request.sourceIp() != null) {
				detail.put("source_ip", request.sourceIp());
			}
			return bestEffortAudit(AuditRecord
					.builder(actor(callerGatewayId), request.identity(), DECISION_ACTION, "denied").node(nodeId)
					.detail(detail).sourceIp(auditableIp(request.sourceIp())).accessModel(accessModel).build());
		}).thenReturn(ConnectDecision.denied());
	}

	private AccessLock firstMatchingLock(AuthorizationRequest request, Set<String> allowedLogins,
			Collection<AccessLock> locks, Instant now) {
		LockMatching.LockSubject subject = new LockMatching.LockSubject(request.identity(),
				request.nodeId() == null ? null : request.nodeId().toString(), request.nodeLabels(),
				Set.copyOf(allowedLogins), request.requestedPrincipal(), request.membership().restrictiveGroups(),
				request.membership().restrictUnknown());
		return locks.stream().filter(lock -> lock.expiresAt() == null || lock.expiresAt().isAfter(now))
				.filter(lock -> LockMatching.matches(lock.targetSelector(), subject, identities))
				.min(java.util.Comparator.comparing(AccessLock::id)).orElse(null);
	}

	private static int remainingSeconds(Instant grantExpiresAt, Instant now) {
		if (grantExpiresAt == null) {
			return 0;
		}
		long remaining = Duration.between(now, grantExpiresAt).toSeconds();
		return (int) Math.max(1, Math.min(remaining, Integer.MAX_VALUE));
	}

	private static Map<String, String> activationDetail(BreakglassActivation activation, GroupMembership membership) {
		Map<String, String> detail = breakglassMembershipDetail(membership);
		detail.put("activation_id", activation.id().toString());
		detail.put("principal", activation.principal());
		if (activation.credentialRef() != null) {
			detail.put("credential_ref", activation.credentialRef());
		}
		return detail;
	}

	private Mono<NodeConnectionInfo> resolveNodeConnection(Node node) {
		NodeConnectionInfo.ConnectorModel model = NodeConnectionInfo.ConnectorModel.fromInventory(node.connectorKind());
		String dial = dialAddress(node);
		return hostVerification(node, model, dial).flatMap(info -> attachFreshOwner(node, info));
	}

	private Mono<NodeConnectionInfo> hostVerification(Node node, NodeConnectionInfo.ConnectorModel model, String dial) {
		return hostKeys.findByNodeId(node.id()).collectList().flatMap(rows -> {
			List<byte[]> pinned = rows.stream().filter(row -> "pinned_key".equals(row.source()))
					.map(row -> wireBlob(row.publicKey())).filter(Objects::nonNull).toList();
			// The node's enrollment host cert(s): russh negotiates only the plain host key
			// at KEX (never the live cert), so the CP hands over the stored cert to verify.
			List<byte[]> hostCerts = rows.stream().filter(row -> "host_ca".equals(row.source()))
					.map(row -> wireBlob(row.hostCertRef())).filter(Objects::nonNull).toList();
			if (hostCerts.isEmpty()) {
				return Mono.just(nodeConnection(node, model, dial, List.of(), List.of(), pinned, List.of()));
			}
			return caRotation.trustedCaKeys("host").map(caLines -> {
				List<byte[]> caKeys = caLines.stream().map(ConnectAuthorizationService::wireBlob)
						.filter(Objects::nonNull).toList();
				// Advertise the host-CA path only as a complete triple - trusted CA key(s) to
				// check the signature, the cert, and the expected principal. Missing any leg
				// the Gateway can't verify (no TOFU), so emit none and let pinned / the
				// empty-warn handle it (upholds the proto invariant: host_certificates
				// non-empty whenever host_ca_keys is set).
				if (caKeys.isEmpty()) {
					return nodeConnection(node, model, dial, List.of(), List.of(), pinned, List.of());
				}
				return nodeConnection(node, model, dial, caKeys, List.of(node.name()), pinned, hostCerts);
			});
		});
	}

	private NodeConnectionInfo nodeConnection(Node node, NodeConnectionInfo.ConnectorModel model, String dial,
			List<byte[]> caKeys, List<String> principals, List<byte[]> pinned, List<byte[]> hostCerts) {
		NodeConnectionInfo info = new NodeConnectionInfo(model, node.name(), dial, caKeys, principals, pinned,
				hostCerts);
		if (!info.hasHostVerification()) {
			LOG.warn(
					"{} node {} ({}) has no host-verification material (no host_ca keys, no pinned host keys); "
							+ "the Gateway will abort the session (no TOFU) - enroll a host cert or pin a host key",
					node.connectorKind(), node.id(), node.name());
		}
		return info;
	}

	private Mono<NodeConnectionInfo> attachFreshOwner(Node node, NodeConnectionInfo info) {
		if (info.connectorKind() != NodeConnectionInfo.ConnectorModel.OUTBOUND_AGENT) {
			return Mono.just(info);
		}
		Instant now = Instant.now();
		return presence.findById(node.id()).filter(owner -> presenceFreshness.isFresh(owner, now)).map(owner -> info
				.withOwner(owner.owningGateway(), owner.gatewayAddr(), owner.nonce(), owner.nonceId().toString()))
				.defaultIfEmpty(info);
	}

	private static String dialAddress(Node node) {
		String address = node.address();
		if (address == null || address.isBlank()) {
			return "";
		}
		String trimmed = address.trim();
		if (hasExplicitPort(trimmed)) {
			return trimmed;
		}
		boolean bareIpv6 = !trimmed.startsWith("[") && trimmed.indexOf(':') != trimmed.lastIndexOf(':');
		return (bareIpv6 ? "[" + trimmed + "]" : trimmed) + ":22";
	}

	private static boolean hasExplicitPort(String address) {
		if (address.startsWith("[")) {
			return address.indexOf("]:") >= 0;
		}
		int firstColon = address.indexOf(':');
		if (firstColon < 0 || firstColon != address.lastIndexOf(':')) {
			return false;
		}
		String port = address.substring(firstColon + 1);
		return !port.isEmpty() && port.chars().allMatch(Character::isDigit);
	}

	private static byte[] wireBlob(String openSshLine) {
		if (openSshLine == null) {
			return null;
		}
		String[] fields = openSshLine.trim().split("\\s+");
		if (fields.length < 2) {
			return null;
		}
		try {
			return Base64.getDecoder().decode(fields[1]);
		} catch (IllegalArgumentException notBase64) {
			return null;
		}
	}

	private int effectiveGrantTtl(int grantTtlSeconds) {
		long ceiling = properties.getMaxGrantTtl().toSeconds();
		long chosen = grantTtlSeconds > 0 ? Math.min(grantTtlSeconds, ceiling) : ceiling;
		return (int) Math.min(chosen, Integer.MAX_VALUE);
	}

	private Mono<ConnectDecision> denyMissingInput(UUID callerGatewayId, String identity, UUID nodeId,
			String sourceIp) {
		return auditDeny(callerGatewayId, identity, nodeId, sourceIp,
				DataPlaneDecision.deny(DataPlaneDecision.Reason.EVALUATION_ERROR, null, null), "missing_input", null,
				null).thenReturn(ConnectDecision.denied());
	}

	private Mono<Void> auditDeny(UUID callerGatewayId, String identity, UUID nodeId, String sourceIp,
			DataPlaneDecision decision, String note, String accessModel, UUID correlationId) {
		return auditDeny(callerGatewayId, identity, nodeId, sourceIp, decision, note, accessModel, correlationId,
				Map.of());
	}

	private Mono<Void> auditDeny(UUID callerGatewayId, String identity, UUID nodeId, String sourceIp,
			DataPlaneDecision decision, String note, String accessModel, UUID correlationId,
			Map<String, String> extraDetail) {
		Map<String, String> detail = new HashMap<>(extraDetail);
		detail.put("reason", decision.reason().name());
		if (sourceIp != null) {
			detail.put("source_ip", sourceIp);
		}
		if (decision.matchedRuleName() != null) {
			detail.put("matched_rule", decision.matchedRuleName());
		}
		// A lock deny names the exact lock, so the row can be tied to the lock.create
		// (and lock.release) rows of that lock rather than to "some lock".
		if (decision.reason() == DataPlaneDecision.Reason.LOCKED && decision.matchedRuleId() != null) {
			detail.put("lock_id", decision.matchedRuleId().toString());
		}
		if (note != null) {
			detail.put("note", note);
		}
		return bestEffortAudit(AuditRecord.builder(actor(callerGatewayId), identity, DECISION_ACTION, "denied")
				.node(nodeId).detail(detail).sourceIp(auditableIp(sourceIp)).accessModel(accessModel)
				.correlationId(correlationId).build());
	}

	private Mono<Void> auditError(UUID callerGatewayId, String identity, UUID nodeId, String sourceIp) {
		Map<String, String> detail = new HashMap<>();
		detail.put("reason", DataPlaneDecision.Reason.EVALUATION_ERROR.name());
		if (sourceIp != null) {
			detail.put("source_ip", sourceIp);
		}
		return bestEffortAudit(AuditRecord.builder(actor(callerGatewayId), identity, DECISION_ACTION, "error")
				.node(nodeId).detail(detail).sourceIp(auditableIp(sourceIp)).build());
	}

	private Mono<Void> bestEffortAudit(AuditRecord record) {
		return audit.record(record).onErrorResume(auditFailure -> {
			LOG.error("authz decision-log write failed (decision still denied): {}", auditFailure.toString());
			return Mono.empty();
		});
	}

	// source_ip carries a DB CHECK (is_ip_or_cidr == ::inet); a value that ::inet
	// would reject is dropped from the COLUMN (kept in detail for forensics) so a
	// malformed source can never fail the audit insert - which on the allow path
	// would roll the connect back to a fail-closed deny, and on the deny path would
	// lose the decision-log row. AuditSourceIp is strict AND non-resolving (no DNS
	// on the event loop).
	private static String auditableIp(String sourceIp) {
		return AuditSourceIp.isCanonicalLiteral(sourceIp) ? sourceIp : null;
	}

	private static String actor(UUID callerGatewayId) {
		return callerGatewayId == null ? "unknown" : callerGatewayId.toString();
	}

	// An EMPTY scope means the credential is unscoped, not that it permits
	// nothing - the wire cannot distinguish "no scope" from "an empty scope", and
	// reading absence as a total refusal would deny every unscoped connect.
	private static boolean outsideCredentialScope(List<String> credentialPrincipals, String requestedPrincipal) {
		return credentialPrincipals != null && !credentialPrincipals.isEmpty()
				&& !credentialPrincipals.contains(requestedPrincipal);
	}

	private static boolean isBlank(String value) {
		return value == null || value.isBlank();
	}

	private static String nullSafe(String value) {
		return value == null ? "" : value;
	}

	private static Map<String, String> labelsOf(JsonNode resolvedLabels) {
		Map<String, String> labels = new HashMap<>();
		if (resolvedLabels != null && resolvedLabels.isObject()) {
			for (var entry : resolvedLabels.properties()) {
				labels.put(entry.getKey(), entry.getValue().asString());
			}
		}
		return labels;
	}

	private static List<String> sortedLabelStrings(JsonNode resolvedLabels) {
		return labelsOf(resolvedLabels).entrySet().stream().map(e -> e.getKey() + "=" + e.getValue()).sorted().toList();
	}
}
