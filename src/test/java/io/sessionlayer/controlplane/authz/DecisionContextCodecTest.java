package io.sessionlayer.controlplane.authz;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class DecisionContextCodecTest {

	@Test
	void serialisesIdentityGroupsAndNodeLabels() {
		DecisionContext ctx = new DecisionContext(UUID.randomUUID(), "node-a", List.of("deploy"), List.of("shell"),
				"deploy", Instant.now().plusSeconds(3600), 7L, Duration.ofSeconds(45), UUID.randomUUID(),
				UUID.randomUUID(), "10.0.0.5", Instant.now(), "alice", List.of("admins", "oncall"),
				List.of("env=prod", "tier=db"), "standing", null, null);

		io.sessionlayer.controlplane.grpc.v1.DecisionContext proto = DecisionContextCodec.toProto(ctx);

		assertThat(proto.getIdentity()).isEqualTo("alice");
		assertThat(proto.getIdentityGroupsList()).containsExactly("admins", "oncall");
		assertThat(proto.getNodeLabelsList()).containsExactly("env=prod", "tier=db");
		assertThat(proto.getNodeName()).isEqualTo("node-a");
		assertThat(proto.getPrincipal()).isEqualTo("deploy");
		assertThat(proto.getPolicyEpoch()).isEqualTo(7L);
		assertThat(proto.getAccessModel())
				.isEqualTo(io.sessionlayer.controlplane.grpc.v1.AccessModel.ACCESS_MODEL_UNSPECIFIED);
		assertThat(proto.getPurpose())
				.isEqualTo(io.sessionlayer.controlplane.grpc.v1.AuthorizePurpose.AUTHORIZE_PURPOSE_SESSION);
		assertThat(proto.getHopDecisionId()).isEmpty();
	}

	@Test
	void aHopDecisionCarriesItsPurposeAndIdAndNothingASessionNeeds() {
		UUID hopId = UUID.randomUUID();
		io.sessionlayer.controlplane.grpc.v1.DecisionContext proto = DecisionContextCodec
				.toProto(DecisionContext.hop(hopId, UUID.randomUUID(), "node-a", Instant.now().plusSeconds(10), 7L,
						UUID.randomUUID(), "10.0.0.5", Instant.now(), "alice"));

		assertThat(proto.getPurpose())
				.isEqualTo(io.sessionlayer.controlplane.grpc.v1.AuthorizePurpose.AUTHORIZE_PURPOSE_PROXY_JUMP_HOP);
		assertThat(proto.getHopDecisionId()).isEqualTo(hopId.toString());
		assertThat(proto.getAllowedLoginsList()).isEmpty();
		assertThat(proto.getCapabilitiesList()).isEmpty();
		assertThat(proto.getPrincipal()).isEmpty();
		assertThat(proto.getSessionId()).isEmpty();
		assertThat(proto.getDecisionTtlSeconds()).isZero();
		assertThat(proto.getSessionDeadlineEpochSeconds()).isZero();
	}

	@Test
	void emitsNonStandingAccessModel() {
		DecisionContext jit = new DecisionContext(UUID.randomUUID(), "node-a", List.of("deploy"), List.of("shell"),
				"deploy", Instant.now().plusSeconds(3600), 7L, Duration.ofSeconds(45), UUID.randomUUID(),
				UUID.randomUUID(), "10.0.0.5", Instant.now(), "alice", List.of(), List.of(), "jit", null, null);
		assertThat(DecisionContextCodec.toProto(jit).getAccessModel())
				.isEqualTo(io.sessionlayer.controlplane.grpc.v1.AccessModel.ACCESS_MODEL_JIT);

		DecisionContext bg = new DecisionContext(UUID.randomUUID(), "node-a", List.of("root"), List.of("shell"), "root",
				Instant.now().plusSeconds(3600), 7L, Duration.ofSeconds(45), UUID.randomUUID(), UUID.randomUUID(),
				"10.0.0.5", Instant.now(), "root", List.of(), List.of(), "breakglass", null, null);
		assertThat(DecisionContextCodec.toProto(bg).getAccessModel())
				.isEqualTo(io.sessionlayer.controlplane.grpc.v1.AccessModel.ACCESS_MODEL_BREAKGLASS);
	}

	@Test
	void toleratesEmptyIdentityAndCollections() {
		DecisionContext ctx = new DecisionContext(UUID.randomUUID(), "node-b", List.of(), List.of(), "", Instant.now(),
				0L, Duration.ZERO, UUID.randomUUID(), UUID.randomUUID(), "", Instant.now(), null, List.of(), List.of(),
				null, null, null);

		io.sessionlayer.controlplane.grpc.v1.DecisionContext proto = DecisionContextCodec.toProto(ctx);

		assertThat(proto.getIdentity()).isEmpty();
		assertThat(proto.getIdentityGroupsList()).isEmpty();
		assertThat(proto.getNodeLabelsList()).isEmpty();
	}

	@Test
	void emitsAResolvedIdleTimeout() {
		DecisionContext ctx = new DecisionContext(UUID.randomUUID(), "node-a", List.of("deploy"), List.of("shell"),
				"deploy", Instant.now().plusSeconds(3600), 7L, Duration.ofSeconds(45), UUID.randomUUID(),
				UUID.randomUUID(), "10.0.0.5", Instant.now(), "alice", List.of(), List.of(), "standing", 300, null);

		assertThat(DecisionContextCodec.toProto(ctx).getIdleTimeoutSeconds()).isEqualTo(300L);
	}

	@Test
	void noResolvedIdleTimeoutKeepsThePreS25BytesIdentical() {
		DecisionContext ctx = new DecisionContext(UUID.randomUUID(), "node-a", List.of("deploy"), List.of("shell"),
				"deploy", Instant.now().plusSeconds(3600), 7L, Duration.ofSeconds(45), UUID.randomUUID(),
				UUID.randomUUID(), "10.0.0.5", Instant.now(), "alice", List.of("admins"), List.of("env=prod"),
				"standing", null, null);

		io.sessionlayer.controlplane.grpc.v1.DecisionContext proto = DecisionContextCodec.toProto(ctx);
		byte[] bytes = DecisionContextCodec.canonicalBytes(proto);

		assertThat(proto.getIdleTimeoutSeconds()).isZero();
		// Field 17 is truly ABSENT, not encoded-as-zero: clearing it changes nothing,
		// so a
		// no-idle-policy decision keeps byte-identity across versions.
		assertThat(proto.toBuilder().clearIdleTimeoutSeconds().build().toByteArray()).isEqualTo(bytes);
	}

	@Test
	void emitsTheSessionDeadlineAsEpochSeconds() {
		Instant deadline = Instant.ofEpochSecond(1_767_254_400L);
		DecisionContext ctx = new DecisionContext(UUID.randomUUID(), "node-a", List.of("deploy"), List.of("shell"),
				"deploy", Instant.now().plusSeconds(3600), 7L, Duration.ofSeconds(45), UUID.randomUUID(),
				UUID.randomUUID(), "10.0.0.5", Instant.now(), "alice", List.of(), List.of(), "standing", null,
				deadline);

		assertThat(DecisionContextCodec.toProto(ctx).getSessionDeadlineEpochSeconds()).isEqualTo(1_767_254_400L);
	}

	// No maximum duration is field 18 absent, which a verifier reads as 0 ("no
	// maximum"), not an
	// encoded zero.
	@Test
	void noSessionDeadlineLeavesField18Absent() {
		DecisionContext ctx = new DecisionContext(UUID.randomUUID(), "node-a", List.of("deploy"), List.of("shell"),
				"deploy", Instant.now().plusSeconds(3600), 7L, Duration.ofSeconds(45), UUID.randomUUID(),
				UUID.randomUUID(), "10.0.0.5", Instant.now(), "alice", List.of(), List.of(), "standing", null, null);

		io.sessionlayer.controlplane.grpc.v1.DecisionContext proto = DecisionContextCodec.toProto(ctx);

		assertThat(proto.getSessionDeadlineEpochSeconds()).isZero();
		assertThat(proto.toBuilder().clearSessionDeadlineEpochSeconds().build().toByteArray())
				.isEqualTo(DecisionContextCodec.canonicalBytes(proto));
	}
}
