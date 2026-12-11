package io.sessionlayer.controlplane.grpc;

import static org.assertj.core.api.Assertions.assertThat;

import io.grpc.Metadata;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.protobuf.ProtoUtils;
import io.sessionlayer.controlplane.agent.AgentJoinException;
import io.sessionlayer.controlplane.ca.backend.CaSigningFailedException;
import io.sessionlayer.controlplane.grpc.v1.AgentIdentityRefusal;
import io.sessionlayer.controlplane.grpc.v1.AgentIdentityRefusalReason;
import org.junit.jupiter.api.Test;

class GrpcErrorsAgentRefusalTest {

	// The wire key agent.proto names, spelled out rather than derived.
	private static final Metadata.Key<AgentIdentityRefusal> REFUSAL = Metadata.Key.of(
			"sessionlayer.controlplane.v1.agentidentityrefusal-bin",
			ProtoUtils.metadataMarshaller(AgentIdentityRefusal.getDefaultInstance()));

	@Test
	void aGenerationMismatchCarriesItsReasonAsABinaryTrailer() {
		StatusRuntimeException status = GrpcErrors.toStatus(
				new AgentJoinException(AgentJoinException.Reason.FAILED_PRECONDITION,
						"generation mismatch (renewal refused)",
						AgentIdentityRefusalReason.AGENT_IDENTITY_REFUSAL_REASON_GENERATION_MISMATCH),
				"RenewAgentIdentity");

		assertThat(status.getStatus().getCode()).isEqualTo(Status.Code.FAILED_PRECONDITION);
		assertThat(status.getTrailers().get(REFUSAL).getReason())
				.isEqualTo(AgentIdentityRefusalReason.AGENT_IDENTITY_REFUSAL_REASON_GENERATION_MISMATCH);
	}

	@Test
	void anAgentRefusalWithoutAReasonCarriesNoTrailer() {
		StatusRuntimeException status = GrpcErrors.toStatus(
				new AgentJoinException(AgentJoinException.Reason.FAILED_PRECONDITION, "refused"), "RenewAgentIdentity");

		assertThat(status.getStatus().getCode()).isEqualTo(Status.Code.FAILED_PRECONDITION);
		assertThat(status.getTrailers() == null || !status.getTrailers().containsKey(REFUSAL)).isTrue();
	}

	/**
	 * A workload issuer the Control Plane could not reach: retryable, and not a
	 * refusal, so no refusal trailer either.
	 */
	@Test
	void anUnavailableWorkloadIssuerIsUnavailable() {
		var unavailable = new AgentJoinException(AgentJoinException.Reason.UNAVAILABLE, "workload issuer unavailable");
		StatusRuntimeException status = GrpcErrors.toStatus(unavailable, "EnrollAgent");

		assertThat(status.getStatus().getCode()).isEqualTo(Status.Code.UNAVAILABLE);
		assertThat(status.getStatus().getDescription()).isEqualTo("workload issuer unavailable");
		assertThat(status.getTrailers() == null || !status.getTrailers().containsKey(REFUSAL)).isTrue();
	}

	@Test
	void aCaThatRefusedToSignIsNotAGenerationMismatch() {
		StatusRuntimeException status = GrpcErrors.toStatus(new CaSigningFailedException("the CA refused") {
		}, "RenewAgentIdentity");

		assertThat(status.getStatus().getCode()).isEqualTo(Status.Code.FAILED_PRECONDITION);
		assertThat(status.getTrailers() == null || !status.getTrailers().containsKey(REFUSAL)).isTrue();
	}
}
