package io.sessionlayer.controlplane.grpc;

import com.google.protobuf.ByteString;
import io.grpc.stub.StreamObserver;
import io.sessionlayer.controlplane.authz.ConnectAuthorizationService;
import io.sessionlayer.controlplane.authz.ConnectDecision;
import io.sessionlayer.controlplane.authz.NodeConnectionInfo;
import io.sessionlayer.controlplane.authz.ProxyJumpHopAuthorization;
import io.sessionlayer.controlplane.authz.SessionLifecycleService;
import io.sessionlayer.controlplane.authz.SignedDecisionContext;
import io.sessionlayer.controlplane.gateway.GatewayRequestException;
import io.sessionlayer.controlplane.grpc.v1.AuthorizationGrpc;
import io.sessionlayer.controlplane.grpc.v1.AuthorizePurpose;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeRequest;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeResponse;
import io.sessionlayer.controlplane.grpc.v1.ConnectorKind;
import io.sessionlayer.controlplane.grpc.v1.Decision;
import io.sessionlayer.controlplane.grpc.v1.ExtendSessionLeaseRequest;
import io.sessionlayer.controlplane.grpc.v1.ExtendSessionLeaseResponse;
import io.sessionlayer.controlplane.grpc.v1.HostVerification;
import io.sessionlayer.controlplane.grpc.v1.NodeConnection;
import io.sessionlayer.controlplane.grpc.v1.NotifySessionEndRequest;
import io.sessionlayer.controlplane.grpc.v1.NotifySessionEndResponse;
import io.sessionlayer.controlplane.grpc.v1.SessionEndReason;
import io.sessionlayer.controlplane.mtls.CertificateFingerprints;
import io.sessionlayer.controlplane.mtls.MtlsContext;
import io.sessionlayer.controlplane.mtls.MtlsPeer;
import io.sessionlayer.controlplane.mtls.MtlsProperties;
import io.sessionlayer.controlplane.observability.CpTracing;
import io.sessionlayer.controlplane.observability.SloMetrics;
import io.sessionlayer.controlplane.pin.AutoPinService;
import java.util.UUID;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

@Service
public class AuthorizationService extends AuthorizationGrpc.AuthorizationImplBase {

	private final ConnectAuthorizationService authorization;
	private final ProxyJumpHopAuthorization hops;
	private final SessionLifecycleService lifecycle;
	private final MtlsProperties properties;
	private final CpTracing tracing;
	private final SloMetrics metrics;
	private final AutoPinService autoPins;

	public AuthorizationService(ConnectAuthorizationService authorization, ProxyJumpHopAuthorization hops,
			SessionLifecycleService lifecycle, MtlsProperties properties, CpTracing tracing, SloMetrics metrics,
			AutoPinService autoPins) {
		this.authorization = authorization;
		this.hops = hops;
		this.autoPins = autoPins;
		this.lifecycle = lifecycle;
		this.properties = properties;
		this.tracing = tracing;
		this.metrics = metrics;
	}

	@Override
	public void authorize(AuthorizeRequest request, StreamObserver<AuthorizeResponse> observer) {
		MtlsPeer peer = MtlsContext.peer();
		io.opentelemetry.context.Context traceParent = CpTracing.OTEL_PARENT.get();
		UUID caller = peer == null ? null : peer.gatewayId();
		// The presented client-cert fingerprint gates the caller Gateway's
		// active/pinned
		// status in the handler - a locked or superseded-cert Gateway is refused on
		// Authorize too, not only at Sign (same pin the sign path enforces).
		String callerFingerprint = (peer == null || peer.certificate() == null)
				? null
				: CertificateFingerprints.sha256Hex(peer.certificate());
		// The break-glass token (field 8) is carried through: when present the CP
		// consumes
		// it atomically, raises the activation + alert, and evaluates the break-glass
		// allow
		// subject to the Lock. The AUTHENTICATED caller is the mTLS peer, never a
		// field.
		// node_name (field 9) is server-side authoritative when set: the CP resolves it
		// via findByName and ignores node_id.
		// credential_principals (field 10) is the outer-leg credential's login scope,
		// applied by the CP as a deny-only reducer. The Gateway already refuses an
		// out-of-scope login locally, so this can never be the only thing standing
		// between a caller and an allow - carrying it is what puts the refusal in the
		// decision log.
		// identity_groups (field 2) is deliberately NOT read: group membership comes
		// from the CP's own per-identity snapshot, so a Gateway cannot assert groups.
		AuthorizePurpose purpose = request.getPurpose();
		if (purpose == AuthorizePurpose.AUTHORIZE_PURPOSE_PROXY_JUMP_HOP) {
			authorizeHop(request, caller, callerFingerprint, traceParent, observer);
			return;
		}
		if (purpose != AuthorizePurpose.AUTHORIZE_PURPOSE_UNSPECIFIED
				&& purpose != AuthorizePurpose.AUTHORIZE_PURPOSE_SESSION) {
			// A purpose this Control Plane does not know decides nothing it could be
			// mistaken for.
			ReactiveBridge.forward(Mono.just(toResponse(ConnectDecision.denied())), observer,
					properties.getRpcTimeout(), "Authorize");
			return;
		}
		Mono<ConnectDecision> decision = authorization
				.authorize(caller, callerFingerprint, request.getIdentity(), parseUuid(request.getNodeId()),
						blankToNull(request.getNodeName()), blankToNull(request.getRequestedPrincipal()),
						blankToNull(request.getSourceIp()), parseUuid(request.getSessionId()),
						blankToNull(request.getBreakglassToken()), request.getCredentialPrincipalsList())
				// The auto-pin step (fields 11-12) runs once the decision is final and its
				// transaction committed. It consumes the pin token whatever the decision,
				// may pin on an ALLOW, and never changes or fails the decision it follows.
				.flatMap(decided -> autoPins
						.afterDecision(caller, request.getPinToken(), request.getPinPublicKeyFingerprint(),
								request.getIdentity(), blankToNull(request.getSourceIp()), decided)
						.thenReturn(decided));
		Mono<AuthorizeResponse> result = tracing.traceAuthorize(traceParent, blankToNull(request.getSessionId()),
				blankToNull(request.getNodeId()), metrics.timeEstablishment(decision))
				.map(AuthorizationService::toResponse);
		ReactiveBridge.forward(result, observer, properties.getRpcTimeout(), "Authorize");
	}

	/**
	 * A ProxyJump hop decision. It never reaches the auto-pin step - a hop carrying
	 * a pin token is denied without consuming it - and it is not a session
	 * establishment, so it is traced but not timed as one.
	 */
	private void authorizeHop(AuthorizeRequest request, UUID caller, String callerFingerprint,
			io.opentelemetry.context.Context traceParent, StreamObserver<AuthorizeResponse> observer) {
		boolean carriesSessionInputs = !request.getRequestedPrincipal().isEmpty()
				|| !request.getBreakglassToken().isEmpty() || !request.getPinToken().isEmpty()
				|| !request.getPinPublicKeyFingerprint().isEmpty();
		Mono<ConnectDecision> decision = hops.decide(new ProxyJumpHopAuthorization.HopRequest(caller, callerFingerprint,
				request.getIdentity(), blankToNull(request.getNodeName()), blankToNull(request.getSourceIp()),
				request.getCredentialPrincipalsList(), carriesSessionInputs));
		Mono<AuthorizeResponse> result = tracing.traceAuthorize(traceParent, null, null, decision)
				.map(AuthorizationService::toResponse);
		ReactiveBridge.forward(result, observer, properties.getRpcTimeout(), "Authorize");
	}

	@Override
	public void notifySessionEnd(NotifySessionEndRequest request, StreamObserver<NotifySessionEndResponse> observer) {
		MtlsPeer peer = MtlsContext.peer();
		UUID caller = peer == null ? null : peer.gatewayId();
		Mono<NotifySessionEndResponse> result = lifecycle
				.endSession(caller, parseUuid(request.getSessionId()), endReason(request.getReason()))
				.map(released -> NotifySessionEndResponse.newBuilder().setReleased(released).build())
				.doOnNext(response -> metrics.recordSessionLifecycle(SloMetrics.RPC_NOTIFY_SESSION_END,
						response.getReleased() ? "released" : "not_released"))
				.doOnError(error -> metrics.recordSessionLifecycle(SloMetrics.RPC_NOTIFY_SESSION_END,
						lifecycleOutcome(error)));
		ReactiveBridge.forward(result, observer, properties.getRpcTimeout(), "NotifySessionEnd");
	}

	@Override
	public void extendSessionLease(ExtendSessionLeaseRequest request,
			StreamObserver<ExtendSessionLeaseResponse> observer) {
		MtlsPeer peer = MtlsContext.peer();
		UUID caller = peer == null ? null : peer.gatewayId();
		Mono<ExtendSessionLeaseResponse> result = lifecycle.extendLease(caller, parseUuid(request.getSessionId()))
				.map(expiry -> ExtendSessionLeaseResponse.newBuilder().setExpiresAtEpochSeconds(expiry.getEpochSecond())
						.build())
				.doOnNext(response -> metrics.recordSessionLifecycle(SloMetrics.RPC_EXTEND_SESSION_LEASE, "extended"))
				.doOnError(error -> metrics.recordSessionLifecycle(SloMetrics.RPC_EXTEND_SESSION_LEASE,
						lifecycleOutcome(error)));
		ReactiveBridge.forward(result, observer, properties.getRpcTimeout(), "ExtendSessionLease");
	}

	private static String lifecycleOutcome(Throwable error) {
		return error instanceof GatewayRequestException ? "refused" : "error";
	}

	private static String endReason(SessionEndReason reason) {
		return switch (reason) {
			case SESSION_END_REASON_EXPIRED -> "expired";
			case SESSION_END_REASON_IDLE_TIMEOUT -> "idle_timeout";
			case SESSION_END_REASON_LOCKED -> "locked";
			case SESSION_END_REASON_ERROR -> "error";
			default -> "closed";
		};
	}

	private static AuthorizeResponse toResponse(ConnectDecision decision) {
		if (!decision.allowed()) {
			return AuthorizeResponse.newBuilder().setDecision(Decision.DECISION_DENY).build();
		}
		SignedDecisionContext signed = decision.signedContext();
		AuthorizeResponse.Builder builder = AuthorizeResponse.newBuilder().setDecision(Decision.DECISION_ALLOW)
				.setContext(signed.context()).setSignedContext(ByteString.copyFrom(signed.signedContext()))
				.setSignature(ByteString.copyFrom(signed.signature()))
				.setSignerCertificate(ByteString.copyFrom(signed.signerCertificateDer()));
		// A ProxyJump hop decision carries no tokens and no node connection.
		if (decision.sessionToken() != null) {
			builder.setSessionToken(decision.sessionToken());
		}
		if (decision.recordingToken() != null) {
			builder.setRecordingToken(decision.recordingToken());
		}
		signed.caChainDer().forEach(der -> builder.addSignerCaChain(ByteString.copyFrom(der)));
		if (decision.nodeConnection() != null) {
			builder.setNodeConnection(toNodeConnection(decision.nodeConnection()));
		}
		return builder.build();
	}

	private static NodeConnection toNodeConnection(NodeConnectionInfo info) {
		HostVerification.Builder verification = HostVerification.newBuilder();
		info.hostCaKeys().forEach(key -> verification.addHostCaKeys(ByteString.copyFrom(key)));
		info.expectedPrincipals().forEach(verification::addExpectedHostPrincipals);
		info.pinnedHostKeys().forEach(key -> verification.addPinnedHostKeys(ByteString.copyFrom(key)));
		info.hostCertificates().forEach(cert -> verification.addHostCertificates(ByteString.copyFrom(cert)));
		NodeConnection.Builder builder = NodeConnection.newBuilder()
				.setConnectorKind(connectorKind(info.connectorKind())).setNodeName(info.nodeName())
				.setDialAddress(info.dialAddress()).setHostVerification(verification.build());
		// HA owner fields ride only when a fresh presence owner exists (agent nodes);
		// empty otherwise so the ingress Gateway fails closed to "node offline".
		if (info.hasOwner()) {
			builder.setOwningGatewayId(info.owningGatewayId()).setOwningGatewayAddr(info.owningGatewayAddr())
					.setOwnerNonce(info.ownerNonce()).setOwnerNonceId(info.ownerNonceId());
		}
		return builder.build();
	}

	private static ConnectorKind connectorKind(NodeConnectionInfo.ConnectorModel model) {
		return switch (model) {
			case AGENTLESS -> ConnectorKind.CONNECTOR_KIND_AGENTLESS;
			case OUTBOUND_AGENT -> ConnectorKind.CONNECTOR_KIND_OUTBOUND_AGENT;
			case UNSPECIFIED -> ConnectorKind.CONNECTOR_KIND_UNSPECIFIED;
		};
	}

	private static UUID parseUuid(String value) {
		if (value == null || value.isBlank()) {
			return null;
		}
		try {
			return UUID.fromString(value);
		} catch (IllegalArgumentException notAUuid) {
			return null; // a malformed id denies (missing/invalid input, fail closed)
		}
	}

	private static String blankToNull(String value) {
		return value == null || value.isBlank() ? null : value;
	}
}
