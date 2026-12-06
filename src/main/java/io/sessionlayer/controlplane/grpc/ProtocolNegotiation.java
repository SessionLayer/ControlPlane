package io.sessionlayer.controlplane.grpc;

import io.grpc.Metadata;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.protobuf.ProtoUtils;
import io.sessionlayer.controlplane.grpc.v1.ComponentInfo;
import io.sessionlayer.controlplane.grpc.v1.NoCommonVersion;
import io.sessionlayer.controlplane.grpc.v1.ProtocolVersion;
import io.sessionlayer.controlplane.protocol.ProtocolVersions;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The Control Plane's side of gRPC version negotiation (handshake.proto):
 * resolving a peer's advertised range against this CP's, and the refusal when
 * they share no version. {@code Handshake.Negotiate} answers with it, and so do
 * {@code EnrollAgent} and {@code RenewAgentIdentity}, which check the range
 * their request carries because they change state. Every caller refuses with
 * the same status and trailer, so a client can tell this refusal from any other
 * FAILED_PRECONDITION by the trailer alone.
 */
final class ProtocolNegotiation {

	private static final Logger LOG = LoggerFactory.getLogger(ProtocolNegotiation.class);

	static final Metadata.Key<NoCommonVersion> NO_COMMON_VERSION_KEY = ProtoUtils
			.keyForProto(NoCommonVersion.getDefaultInstance());

	private ProtocolNegotiation() {
	}

	static Optional<ProtocolVersion> resolve(ComponentInfo peer) {
		return VersionNegotiator.highestCommon(peer.getProtocolMin(), peer.getProtocolMax(),
				ProtocolVersions.SUPPORTED_MIN, ProtocolVersions.SUPPORTED_MAX);
	}

	static StatusRuntimeException noCommonVersion(ComponentInfo peer, String operation) {
		ProtocolVersion serverMin = ProtocolVersions.SUPPORTED_MIN;
		ProtocolVersion serverMax = ProtocolVersions.SUPPORTED_MAX;
		String description = String.format("no common protocol version: client=[%s,%s] server=[%s,%s]",
				ProtocolVersions.display(peer.getProtocolMin()), ProtocolVersions.display(peer.getProtocolMax()),
				ProtocolVersions.display(serverMin), ProtocolVersions.display(serverMax));
		LOG.warn("{} rejected: {}", operation, description);

		Metadata trailers = new Metadata();
		trailers.put(NO_COMMON_VERSION_KEY, NoCommonVersion.newBuilder().setClientMin(peer.getProtocolMin())
				.setClientMax(peer.getProtocolMax()).setServerMin(serverMin).setServerMax(serverMax).build());

		return Status.FAILED_PRECONDITION.withDescription(description).asRuntimeException(trailers);
	}
}
