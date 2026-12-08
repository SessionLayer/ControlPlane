package io.sessionlayer.controlplane.gateway;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.ca.CaSignerService;
import io.sessionlayer.controlplane.ca.CertificateRequest;
import io.sessionlayer.controlplane.ca.OpenSshCertificate;
import io.sessionlayer.controlplane.ca.SshCertSigner;
import io.sessionlayer.controlplane.ca.backend.CaSigningFailedException;
import io.sessionlayer.controlplane.ca.cert.CertificateParameters;
import io.sessionlayer.controlplane.ca.cert.CertificateProfiles;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.data.Uuids;
import io.sessionlayer.controlplane.data.runtime.GatewayIdentity;
import io.sessionlayer.controlplane.data.runtime.GatewayIdentityRepository;
import io.sessionlayer.controlplane.data.runtime.Node;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.mtls.MtlsProperties;
import java.security.interfaces.ECPublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

/**
 * Signs the Gateway's outer host certificate for one ProxyJump hop (W-95). The
 * certificate is signed only against an allowed hop decision that this same
 * Gateway obtained moments before, once, and it certifies only the node's
 * registered name and the aliases {@code sessionlayer.proxy-jump.
 * host-cert-dns-suffixes} make of it. Nothing in the request chooses a
 * principal, so a Gateway key is never accepted as a node the hop was not
 * allowed to reach.
 */
@Service
public class GatewayHostCertificateService {

	private static final String ACTION = "gateway.host_cert.sign";

	private final CaSignerService caSigner;
	private final GatewayIdentityRepository gatewayIdentities;
	private final NodeRepository nodes;
	private final ProxyJumpHops hops;
	private final ProxyJumpProperties proxyJump;
	private final MtlsProperties properties;
	private final AuditEventStore audit;

	public GatewayHostCertificateService(CaSignerService caSigner, GatewayIdentityRepository gatewayIdentities,
			NodeRepository nodes, ProxyJumpHops hops, ProxyJumpProperties proxyJump, MtlsProperties properties,
			AuditEventStore audit) {
		this.caSigner = caSigner;
		this.gatewayIdentities = gatewayIdentities;
		this.nodes = nodes;
		this.hops = hops;
		this.proxyJump = proxyJump;
		this.properties = properties;
		this.audit = audit;
	}

	/**
	 * Malformed requests are refused before any hop decision is looked at, so a
	 * mistake never consumes one.
	 *
	 * @param requestedPrincipals
	 *            the deprecated {@code host_principals}: must be empty
	 */
	public Mono<IssuedHostCertificate> sign(UUID callerGatewayId, String presentedFingerprint, byte[] hostPublicKeyWire,
			String hopDecisionId, String nodeId, List<String> requestedPrincipals) {
		if (callerGatewayId == null || presentedFingerprint == null) {
			return Mono.error(unauthenticated());
		}
		if (requestedPrincipals != null && !requestedPrincipals.isEmpty()) {
			return Mono.error(invalid("host_principals must be empty: the Control Plane chooses the principals"));
		}
		UUID hop = uuid(hopDecisionId);
		UUID node = uuid(nodeId);
		if (hop == null || node == null) {
			return Mono.error(invalid("hop_decision_id and node_id must be the UUIDs of an allowed hop decision"));
		}
		ECPublicKey hostKey;
		try {
			hostKey = SshEcdsaPublicKeys.parse(hostPublicKeyWire);
		} catch (RuntimeException malformed) {
			return Mono.error(invalid("invalid host key"));
		}
		return gatewayIdentities.findById(callerGatewayId).switchIfEmpty(Mono.error(unauthenticated()))
				.flatMap(identity -> signFor(identity, presentedFingerprint, hostKey, hop, node));
	}

	private Mono<IssuedHostCertificate> signFor(GatewayIdentity identity, String presentedFingerprint,
			ECPublicKey hostKey, UUID hopDecisionId, UUID nodeId) {
		// The lock IS the revocation: a locked/revoked Gateway gets no reissue and its
		// outstanding host cert expires on its short TTL (fail closed). A superseded
		// certificate is refused like at every other signing call.
		if (!"active".equals(identity.status())) {
			return denied(identity, hopDecisionId, "inactive");
		}
		if (!presentedFingerprint.equals(identity.fingerprint())
				&& !presentedFingerprint.equals(identity.prevFingerprint())) {
			return denied(identity, hopDecisionId, "certificate_not_pinned");
		}
		return hops.consume(hopDecisionId).flatMap(hop -> {
			if (!identity.id().equals(hop.gatewayId())) {
				return denied(identity, hopDecisionId, "hop_other_gateway");
			}
			if (!nodeId.equals(hop.nodeId())) {
				return denied(identity, hopDecisionId, "hop_node_mismatch");
			}
			if (!hop.live()) {
				return denied(identity, hopDecisionId, "hop_expired");
			}
			return nodes.findById(nodeId)
					.flatMap(node -> "active".equals(node.status())
							? sign(identity, hostKey, hopDecisionId, node)
							: denied(identity, hopDecisionId, "node_" + node.status()))
					.switchIfEmpty(Mono.defer(() -> denied(identity, hopDecisionId, "node_unknown")));
		}).switchIfEmpty(Mono.defer(() -> denied(identity, hopDecisionId, "hop_unknown_or_used")));
	}

	private Mono<IssuedHostCertificate> sign(GatewayIdentity identity, ECPublicKey hostKey, UUID hopDecisionId,
			Node node) {
		List<String> principals = principalsFor(node.name(), proxyJump.getHostCertDnsSuffixes());
		return caSigner.activeSigner("host").flatMap(signer -> {
			Instant now = Instant.now();
			Instant notBefore = now.minus(properties.getCertBackdate());
			Instant notAfter = now.plus(properties.getHostCertTtl());
			return Mono.fromCallable(() -> mint(signer, identity.name(), hostKey, principals, notBefore, notAfter))
					.subscribeOn(Schedulers.boundedElastic())
					.flatMap(cert -> audit.record(identity.name(), identity.name(), ACTION, "success", null, node.id(),
							Map.of("principals", String.join(",", principals), "hop_decision_id",
									hopDecisionId.toString(), "not_after",
									Long.toString(cert.validBeforeEpochSeconds())))
							.thenReturn(cert));
		}).onErrorResume(CaSignerService.NoSignerAvailable.class,
				unavailable -> audit
						.record(identity.name(), identity.name(), ACTION, "denied", null, node.id(),
								Map.of("reason", "ca_unavailable", "hop_decision_id", hopDecisionId.toString()))
						.then(Mono.error(unavailable)))
				// A key service that refused is neither an absent CA nor a client fault, so
				// it needs its own audited branch; one that could not be reached is audited
				// as unavailable. The reason is a fixed constant: a key service's response
				// text must not reach the audit trail.
				.onErrorResume(CaSigningFailedException.class,
						failed -> audit.record(identity.name(), identity.name(), ACTION, "denied", null, node.id(),
								Map.of("reason", SessionCertificateService.reasonFor(failed), "hop_decision_id",
										hopDecisionId.toString()))
								.then(Mono.error(failed)));
	}

	/**
	 * The node's registered name, then {@code <name>.<suffix>} for each configured
	 * suffix: the only names a client may dial the node by and accept this
	 * certificate.
	 */
	static List<String> principalsFor(String registeredName, List<String> suffixes) {
		List<String> principals = new ArrayList<>();
		principals.add(registeredName);
		for (String suffix : suffixes) {
			principals.add(registeredName + "." + suffix);
		}
		return List.copyOf(principals);
	}

	private static IssuedHostCertificate mint(SshCertSigner signer, String gatewayName, ECPublicKey hostKey,
			List<String> principals, Instant notBefore, Instant notAfter) {
		CertificateParameters params = CertificateProfiles.gatewayHostCert(gatewayName, principals, notBefore, notAfter,
				serial());
		OpenSshCertificate cert = signer.signCertificate(new CertificateRequest(hostKey, params));
		return new IssuedHostCertificate(cert.certificateLine(), cert.blob(), cert.validAfter().getEpochSecond(),
				cert.validBefore().getEpochSecond());
	}

	private static long serial() {
		UUID id = Uuids.v7();
		return id.getMostSignificantBits() & Long.MAX_VALUE;
	}

	private static UUID uuid(String value) {
		if (value == null || value.isBlank()) {
			return null;
		}
		try {
			// UUID.fromString also accepts shortened groups ("1-1-1-1-1"); only the
			// canonical form names a hop decision.
			UUID parsed = UUID.fromString(value);
			return parsed.toString().equalsIgnoreCase(value) ? parsed : null;
		} catch (IllegalArgumentException notAUuid) {
			return null;
		}
	}

	private Mono<IssuedHostCertificate> denied(GatewayIdentity identity, UUID hopDecisionId, String reason) {
		Map<String, String> detail = new HashMap<>();
		detail.put("reason", reason);
		detail.put("hop_decision_id", hopDecisionId.toString());
		return audit.record(identity.name(), identity.name(), ACTION, "denied", null, null, detail)
				.then(Mono.error(new GatewayRequestException(GatewayRequestException.Reason.PERMISSION_DENIED,
						"host certificate refused")));
	}

	private static GatewayRequestException invalid(String message) {
		return new GatewayRequestException(GatewayRequestException.Reason.INVALID_ARGUMENT, message);
	}

	private static GatewayRequestException unauthenticated() {
		return new GatewayRequestException(GatewayRequestException.Reason.UNAUTHENTICATED, "gateway identity unknown");
	}
}
