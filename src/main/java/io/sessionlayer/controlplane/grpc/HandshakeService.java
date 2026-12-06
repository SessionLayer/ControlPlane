package io.sessionlayer.controlplane.grpc;

import io.grpc.stub.StreamObserver;
import io.sessionlayer.controlplane.config.ComponentDescriptor;
import io.sessionlayer.controlplane.grpc.v1.ClientHello;
import io.sessionlayer.controlplane.grpc.v1.ComponentInfo;
import io.sessionlayer.controlplane.grpc.v1.HandshakeGrpc;
import io.sessionlayer.controlplane.grpc.v1.ProtocolVersion;
import io.sessionlayer.controlplane.grpc.v1.ServerHello;
import io.sessionlayer.controlplane.protocol.ProtocolVersions;
import java.util.Optional;
import org.springframework.stereotype.Service;

@Service
public class HandshakeService extends HandshakeGrpc.HandshakeImplBase {

	private final ComponentDescriptor descriptor;

	public HandshakeService(ComponentDescriptor descriptor) {
		this.descriptor = descriptor;
	}

	@Override
	public void negotiate(ClientHello request, StreamObserver<ServerHello> responseObserver) {
		ComponentInfo client = request.getClient();
		Optional<ProtocolVersion> selected = ProtocolNegotiation.resolve(client);

		if (selected.isEmpty()) {
			responseObserver.onError(ProtocolNegotiation.noCommonVersion(client, "Handshake.Negotiate"));
			return;
		}

		ServerHello reply = ServerHello.newBuilder().setServer(serverComponentInfo()).setSelected(selected.get())
				.build();
		responseObserver.onNext(reply);
		responseObserver.onCompleted();
	}

	private ComponentInfo serverComponentInfo() {
		return ComponentInfo.newBuilder().setName(descriptor.name()).setSemver(descriptor.version())
				.setProtocolMin(ProtocolVersions.SUPPORTED_MIN).setProtocolMax(ProtocolVersions.SUPPORTED_MAX).build();
	}
}
