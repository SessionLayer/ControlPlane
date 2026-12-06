package io.sessionlayer.controlplane.grpc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.protobuf.ProtoUtils;
import io.sessionlayer.controlplane.config.ComponentDescriptor;
import io.sessionlayer.controlplane.grpc.v1.ClientHello;
import io.sessionlayer.controlplane.grpc.v1.ComponentInfo;
import io.sessionlayer.controlplane.grpc.v1.HandshakeGrpc;
import io.sessionlayer.controlplane.grpc.v1.NoCommonVersion;
import io.sessionlayer.controlplane.grpc.v1.ServerHello;
import io.sessionlayer.controlplane.protocol.ProtocolVersions;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class HandshakeServiceTest {

	// The wire key handshake.proto names, spelled out rather than derived, so a
	// change to how the server builds it cannot pass unnoticed.
	private static final Metadata.Key<NoCommonVersion> NO_COMMON_VERSION = Metadata.Key.of(
			"sessionlayer.controlplane.v1.nocommonversion-bin",
			ProtoUtils.metadataMarshaller(NoCommonVersion.getDefaultInstance()));

	private Server server;
	private ManagedChannel channel;
	private HandshakeGrpc.HandshakeBlockingStub stub;

	@BeforeEach
	void startInProcessServer() throws Exception {
		String name = InProcessServerBuilder.generateName();
		server = InProcessServerBuilder.forName(name).directExecutor()
				.addService(new HandshakeService(new ComponentDescriptor("0.1.0"))).build().start();
		channel = InProcessChannelBuilder.forName(name).directExecutor().build();
		stub = HandshakeGrpc.newBlockingStub(channel);
	}

	@AfterEach
	void stopInProcessServer() throws Exception {
		channel.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
		server.shutdownNow().awaitTermination(5, TimeUnit.SECONDS);
	}

	@Test
	void negotiateResolvesTheGaBaselineAndEchoesServerIdentity() {
		ServerHello reply = stub.negotiate(clientHello(1, 1, 1, 1));

		assertThat(reply.getSelected().getMajor()).isEqualTo(1);
		assertThat(reply.getSelected().getMinor()).isEqualTo(1);
		assertThat(reply.getServer().getName()).isEqualTo(ComponentDescriptor.NAME);
		assertThat(reply.getServer().getSemver()).isEqualTo("0.1.0");
		assertThat(reply.getServer().getProtocolMin()).isEqualTo(ProtocolVersions.of(1, 1));
		assertThat(reply.getServer().getProtocolMax()).isEqualTo(ProtocolVersions.of(1, 1));
	}

	@Test
	void negotiateFailsClosedWithFailedPreconditionWhenNoCommonVersion() {
		assertThatThrownBy(() -> stub.negotiate(clientHello(2, 0, 2, 0))).isInstanceOfSatisfying(
				StatusRuntimeException.class,
				ex -> assertThat(ex.getStatus().getCode()).isEqualTo(Status.Code.FAILED_PRECONDITION));
	}

	@Test
	void aRetiredOnePointZeroPeerIsRefusedWithTheNoCommonVersionTrailer() {
		StatusRuntimeException refused = catchThrowableOfType(StatusRuntimeException.class,
				() -> stub.negotiate(clientHello(1, 0, 1, 0)));

		assertThat(refused.getStatus().getCode()).isEqualTo(Status.Code.FAILED_PRECONDITION);
		NoCommonVersion detail = refused.getTrailers().get(NO_COMMON_VERSION);
		assertThat(detail).isNotNull();
		assertThat(detail.getClientMin()).isEqualTo(ProtocolVersions.of(1, 0));
		assertThat(detail.getClientMax()).isEqualTo(ProtocolVersions.of(1, 0));
		assertThat(detail.getServerMin()).isEqualTo(ProtocolVersions.of(1, 1));
		assertThat(detail.getServerMax()).isEqualTo(ProtocolVersions.of(1, 1));
	}

	@Test
	void aRangeSpanningMajorsIsRefused() {
		StatusRuntimeException refused = catchThrowableOfType(StatusRuntimeException.class,
				() -> stub.negotiate(clientHello(1, 1, 2, 0)));

		assertThat(refused.getStatus().getCode()).isEqualTo(Status.Code.FAILED_PRECONDITION);
		assertThat(refused.getTrailers().get(NO_COMMON_VERSION)).isNotNull();
	}

	private static ClientHello clientHello(int minMajor, int minMinor, int maxMajor, int maxMinor) {
		return ClientHello.newBuilder()
				.setClient(ComponentInfo.newBuilder().setName("SessionLayer Gateway").setSemver("0.1.0")
						.setProtocolMin(ProtocolVersions.of(minMajor, minMinor))
						.setProtocolMax(ProtocolVersions.of(maxMajor, maxMinor)).build())
				.build();
	}
}
