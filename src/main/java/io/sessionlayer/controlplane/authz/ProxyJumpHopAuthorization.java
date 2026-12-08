package io.sessionlayer.controlplane.authz;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.data.config.DpRule;
import io.sessionlayer.controlplane.data.config.DpRuleRepository;
import io.sessionlayer.controlplane.data.config.PolicyEpochRepository;
import io.sessionlayer.controlplane.data.runtime.AccessLock;
import io.sessionlayer.controlplane.data.runtime.AccessLockRepository;
import io.sessionlayer.controlplane.data.runtime.GatewayIdentity;
import io.sessionlayer.controlplane.data.runtime.GatewayIdentityRepository;
import io.sessionlayer.controlplane.data.runtime.JitRequest;
import io.sessionlayer.controlplane.data.runtime.Node;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.gateway.ProxyJumpHops;
import io.sessionlayer.controlplane.gateway.ProxyJumpProperties;
import io.sessionlayer.controlplane.jit.JitLifecycleService;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ObjectNode;

/**
 * The ProxyJump hop decision (authz.proto, AuthorizePurpose): may this identity
 * reach this node at all? The client checks the Gateway's host certificate
 * during the inner hop's key exchange, before it names the login it wants, so
 * the Gateway asks this first and gets a certificate only against an allowed
 * hop. The inner hop's own Authorize, with the real login, still decides the
 * session.
 *
 * <p>
 * The evaluation is a connect's, made for no particular login: standing grants
 * and every usable JIT grant on the node, deny rules, and Locks, where a Lock
 * on any login the identity may use there denies the hop. It allows when at
 * least one login survives, within the outer-leg credential's scope when that
 * is set. An allowed hop changes nothing but its own record - the single-use
 * {@link ProxyJumpHops} row and its {@code authz.decision} audit row: no
 * session row, no lease, no token, and a JIT grant it counts is not activated.
 */
@Service
public class ProxyJumpHopAuthorization {

	static final String PURPOSE = "proxy_jump_hop";

	private static final Logger LOG = LoggerFactory.getLogger(ProxyJumpHopAuthorization.class);
	private static final String DECISION_ACTION = "authz.decision";

	private final NodeRepository nodes;
	private final DpRuleRepository dpRules;
	private final AccessLockRepository accessLocks;
	private final PolicyEpochRepository policyEpochs;
	private final GatewayIdentityRepository gatewayIdentities;
	private final PolicyEngine engine;
	private final GroupMembershipSource groupMembership;
	private final DecisionContextSigner signer;
	private final JitLifecycleService jit;
	private final AuditEventStore audit;
	private final ProxyJumpHops hops;
	private final ProxyJumpProperties proxyJump;
	private final ObjectMapper objectMapper;
	private final TransactionalOperator tx;
	private final IdentityMatching identities;

	public ProxyJumpHopAuthorization(NodeRepository nodes, DpRuleRepository dpRules, AccessLockRepository accessLocks,
			PolicyEpochRepository policyEpochs, GatewayIdentityRepository gatewayIdentities, PolicyEngine engine,
			GroupMembershipSource groupMembership, DecisionContextSigner signer, JitLifecycleService jit,
			AuditEventStore audit, ProxyJumpHops hops, ProxyJumpProperties proxyJump, ObjectMapper objectMapper,
			TransactionalOperator tx, IdentityMatching identities) {
		this.nodes = nodes;
		this.dpRules = dpRules;
		this.accessLocks = accessLocks;
		this.policyEpochs = policyEpochs;
		this.gatewayIdentities = gatewayIdentities;
		this.engine = engine;
		this.groupMembership = groupMembership;
		this.signer = signer;
		this.jit = jit;
		this.audit = audit;
		this.hops = hops;
		this.proxyJump = proxyJump;
		this.objectMapper = objectMapper;
		this.tx = tx;
		this.identities = identities;
	}

	/**
	 * One hop request, as the Gateway sent it.
	 *
	 * @param carriesSessionInputs
	 *            the request set a login, a break-glass token or a pin field, none
	 *            of which a hop may carry; it is denied and none of them is
	 *            consumed
	 */
	public record HopRequest(UUID callerGatewayId, String presentedFingerprint, String identity, String nodeName,
			String sourceIp, List<String> credentialPrincipals, boolean carriesSessionInputs) {
	}

	public Mono<ConnectDecision> decide(HopRequest request) {
		UUID caller = request.callerGatewayId();
		String rawIdentity = request.identity();
		String sourceIp = request.sourceIp();
		if (caller == null || isBlank(rawIdentity) || isBlank(request.nodeName())) {
			return deny(caller, rawIdentity, null, sourceIp, DataPlaneDecision.Reason.EVALUATION_ERROR,
					"missing_input");
		}
		if (request.carriesSessionInputs()) {
			return deny(caller, rawIdentity, null, sourceIp, DataPlaneDecision.Reason.EVALUATION_ERROR,
					"hop_carries_session_input");
		}
		// The same identity rules a connect applies: an identity that could pass for
		// another, or a malformed service-account principal, is refused unfolded.
		String refusal = identities.refusal(rawIdentity, true);
		if (refusal != null) {
			return deny(caller, rawIdentity, null, sourceIp, DataPlaneDecision.Reason.NO_MATCHING_ALLOW, refusal);
		}
		String identity = identities.canonical(rawIdentity);
		return requireActiveGateway(caller, request.presentedFingerprint())
				.flatMap(gateway -> nodes.findByName(request.nodeName())
						.flatMap(node -> evaluate(gateway, node, identity, sourceIp, request.credentialPrincipals()))
						.switchIfEmpty(Mono.defer(() -> deny(caller, identity, null, sourceIp,
								DataPlaneDecision.Reason.NO_MATCHING_ALLOW, "node_unknown"))))
				.switchIfEmpty(Mono.defer(() -> deny(caller, identity, null, sourceIp,
						DataPlaneDecision.Reason.NO_MATCHING_ALLOW, "gateway_not_authorized")))
				.onErrorResume(failure -> {
					LOG.warn("proxy-jump hop authorization failed closed: {}", failure.toString());
					return deny(caller, identity, null, sourceIp, DataPlaneDecision.Reason.EVALUATION_ERROR,
							"evaluation_error");
				});
	}

	/**
	 * The calling Gateway must be active and present the certificate pinned for it,
	 * as for a connect.
	 */
	private Mono<GatewayIdentity> requireActiveGateway(UUID callerGatewayId, String presentedFingerprint) {
		if (presentedFingerprint == null) {
			return Mono.empty();
		}
		return gatewayIdentities.findById(callerGatewayId).filter(
				gateway -> "active".equals(gateway.status()) && (presentedFingerprint.equals(gateway.fingerprint())
						|| presentedFingerprint.equals(gateway.prevFingerprint())));
	}

	private Mono<ConnectDecision> evaluate(GatewayIdentity gateway, Node node, String identity, String sourceIp,
			List<String> credentialPrincipals) {
		UUID caller = gateway.id();
		if (!"active".equals(node.status())) {
			return deny(caller, identity, node.id(), sourceIp, DataPlaneDecision.Reason.NO_MATCHING_ALLOW,
					"node_" + node.status());
		}
		Instant now = Instant.now();
		Mono<Long> epochMono = policyEpochs.findSingleton().map(e -> e.epoch()).defaultIfEmpty(0L);
		Mono<GroupMembership> membershipMono = groupMembership.membership(identity, now);
		Mono<List<JitRequest>> jitGrants = jit.findUsableGrants(identity, node.id(), now);
		// Grants first, then locks, as for a connect: the lock set is observed no
		// earlier than the grant set, so a lock added with a grant is never missed.
		return dpRules.findAll().collectList().flatMap(grants -> accessLocks.findAll().collectList()
				.flatMap(locks -> Mono.zip(epochMono, membershipMono, jitGrants).flatMap(meta -> {
					AuthorizationRequest evaluated = new AuthorizationRequest(identity, meta.getT2(), node.id(),
							labelsOf(node.resolvedLabels()), sourceIp, null);
					List<DpRule> rules = new ArrayList<>(grants);
					meta.getT3().forEach(grant -> rules.add(syntheticJitRule(grant, identity)));
					return decide(caller, node, evaluated, rules, locks, credentialPrincipals, meta.getT1(), now);
				})));
	}

	private Mono<ConnectDecision> decide(UUID caller, Node node, AuthorizationRequest request, List<DpRule> rules,
			List<AccessLock> locks, List<String> credentialPrincipals, long epoch, Instant now) {
		DataPlaneDecision decision = engine.evaluate(request, rules, locks, now);
		if (!decision.allowed()) {
			return deny(caller, request.identity(), node.id(), request.sourceIp(), decision, null,
					Map.of("group_membership", request.membership().label()));
		}
		List<String> logins = decision.sortedLogins();
		if (credentialPrincipals != null && !credentialPrincipals.isEmpty()
				&& logins.stream().noneMatch(credentialPrincipals::contains)) {
			return deny(caller, request.identity(), node.id(), request.sourceIp(),
					DataPlaneDecision.Reason.PRINCIPAL_NOT_ALLOWED, "credential_principal_scope");
		}
		UUID hopDecisionId = UUID.randomUUID();
		Mono<ConnectDecision> body = hops
				.record(hopDecisionId, caller, node.id(), request.identity(), proxyJump.getHopWindow())
				.flatMap(signBefore -> signer.sign(DecisionContext.hop(hopDecisionId, node.id(), node.name(),
						signBefore, epoch, caller, request.sourceIp(), now, request.identity())))
				.flatMap(signed -> {
					Map<String, String> detail = new HashMap<>();
					detail.put("purpose", PURPOSE);
					detail.put("hop_decision_id", hopDecisionId.toString());
					detail.put("matched_rule", decision.matchedRuleName() == null ? "" : decision.matchedRuleName());
					detail.put("policy_epoch", Long.toString(epoch));
					detail.put("group_membership", request.membership().label());
					// The decision row is written in the hop's transaction, so a hop that is
					// not audited is not recorded either, and cannot be used.
					return audit
							.record(AuditRecord
									.builder(caller.toString(), request.identity(), DECISION_ACTION, "success")
									.node(node.id()).detail(detail).sourceIp(auditableIp(request.sourceIp())).build())
							.thenReturn(ConnectDecision.allow(signed, null, null, null,
									new ConnectDecision.TraceInfo(null, node.id(), hopDecisionId)));
				});
		return tx.transactional(body);
	}

	/**
	 * A usable JIT grant, as one more allow rule for its login. It counts towards
	 * the hop's permitted logins and is not activated: the hop opens nothing.
	 */
	private DpRule syntheticJitRule(JitRequest grant, String identity) {
		ObjectNode identitySelector = objectMapper.createObjectNode();
		identitySelector.putArray("identities").add(identity);
		return DpRule.create("jit:" + (grant.jitPolicyName() == null ? "" : grant.jitPolicyName()), identitySelector,
				null, null, List.of(grant.principal()), 0,
				grant.capabilities() == null ? List.of() : grant.capabilities(), "allow", "jit");
	}

	private Mono<ConnectDecision> deny(UUID caller, String identity, UUID nodeId, String sourceIp,
			DataPlaneDecision.Reason reason, String note) {
		return deny(caller, identity, nodeId, sourceIp, DataPlaneDecision.deny(reason, null, null), note, Map.of());
	}

	private Mono<ConnectDecision> deny(UUID caller, String identity, UUID nodeId, String sourceIp,
			DataPlaneDecision decision, String note, Map<String, String> extraDetail) {
		Map<String, String> detail = new HashMap<>(extraDetail);
		detail.put("purpose", PURPOSE);
		detail.put("reason", decision.reason().name());
		if (sourceIp != null) {
			detail.put("source_ip", sourceIp);
		}
		if (decision.matchedRuleName() != null) {
			detail.put("matched_rule", decision.matchedRuleName());
		}
		if (decision.reason() == DataPlaneDecision.Reason.LOCKED && decision.matchedRuleId() != null) {
			detail.put("lock_id", decision.matchedRuleId().toString());
		}
		if (note != null) {
			detail.put("note", note);
		}
		AuditRecord record = AuditRecord
				.builder(caller == null ? "unknown" : caller.toString(), identity, DECISION_ACTION, "denied")
				.node(nodeId).detail(detail).sourceIp(auditableIp(sourceIp)).build();
		return audit.record(record).onErrorResume(failure -> {
			LOG.error("hop decision-log write failed (decision still denied): {}", failure.toString());
			return Mono.empty();
		}).thenReturn(ConnectDecision.denied());
	}

	private static String auditableIp(String sourceIp) {
		return AuditSourceIp.isCanonicalLiteral(sourceIp) ? sourceIp : null;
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

	private static boolean isBlank(String value) {
		return value == null || value.isBlank();
	}
}
