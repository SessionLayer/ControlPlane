package io.sessionlayer.controlplane.jit;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.jit.JitApprovalChain.Level;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

class JitApprovalChainTest {

	private final ObjectMapper mapper = new ObjectMapper();

	@Test
	void parsesLevels() {
		List<Level> levels = JitApprovalChain.levels(chain("email", "boss@corp", "oidc_group", "secops"));
		assertThat(levels).containsExactly(new Level("email", "boss@corp"), new Level("oidc_group", "secops"));
	}

	@Test
	void emailLevelMatchesIdentityOnly() {
		Level level = new Level("email", "boss@corp");
		assertThat(JitApprovalChain.matches(level, "boss@corp", List.of(), IdentityMatching.EMAIL)).isTrue();
		assertThat(JitApprovalChain.matches(level, "other@corp", List.of("boss@corp"), IdentityMatching.EMAIL))
				.isFalse();
	}

	/**
	 * An email level names a person in any spelling, but a service account only by
	 * its own principal, and an opaque deployment compares exactly.
	 */
	@Test
	void emailLevelNamesThePersonInAnySpelling() {
		Level level = new Level("email", "Boss@Corp.Example");
		assertThat(JitApprovalChain.matches(level, "boss@corp.example", List.of(), IdentityMatching.EMAIL)).isTrue();
		assertThat(JitApprovalChain.matches(level, "sa:Boss@Corp.Example", List.of(), IdentityMatching.EMAIL))
				.isFalse();
		assertThat(JitApprovalChain.matches(level, "boss@corp.example", List.of(), IdentityMatching.EXACT)).isFalse();
	}

	@Test
	void anApproverHasActedUnderAnySpelling() {
		ArrayNode approvals = JitApprovalChain.append(mapper, null, "a@corp", 0, "approve", "ok", Instant.now());
		assertThat(JitApprovalChain.hasActed(approvals, "A@Corp", IdentityMatching.EMAIL)).isTrue();
		assertThat(JitApprovalChain.hasActed(approvals, "A@Corp", IdentityMatching.EXACT)).isFalse();
	}

	@Test
	void groupLevelMatchesMembership() {
		Level level = new Level("oidc_group", "secops");
		assertThat(JitApprovalChain.matches(level, "any@corp", List.of("secops", "eng"), IdentityMatching.EMAIL))
				.isTrue();
		assertThat(JitApprovalChain.matches(level, "any@corp", List.of("eng"), IdentityMatching.EMAIL)).isFalse();
	}

	@Test
	void unknownLevelKindMatchesNoOne() {
		assertThat(JitApprovalChain.matches(new Level("magic", "x"), "x", List.of("x"), IdentityMatching.EMAIL))
				.isFalse();
	}

	@Test
	void approvedCountAndActingTrackDistinctApprovers() {
		ArrayNode approvals = JitApprovalChain.append(mapper, null, "a@corp", 0, "approve", "ok", Instant.now());
		assertThat(JitApprovalChain.approvedCount(approvals)).isEqualTo(1);
		assertThat(JitApprovalChain.hasActed(approvals, "a@corp", IdentityMatching.EMAIL)).isTrue();
		assertThat(JitApprovalChain.hasActed(approvals, "b@corp", IdentityMatching.EMAIL)).isFalse();

		ArrayNode two = JitApprovalChain.append(mapper, approvals, "b@corp", 1, "approve", null, Instant.now());
		assertThat(JitApprovalChain.approvedCount(two)).isEqualTo(2);
	}

	@Test
	void denyDoesNotCountAsAnApproval() {
		ArrayNode approvals = JitApprovalChain.append(mapper, null, "a@corp", 0, "deny", "no", Instant.now());
		assertThat(JitApprovalChain.approvedCount(approvals)).isZero();
		assertThat(JitApprovalChain.hasActed(approvals, "a@corp", IdentityMatching.EMAIL)).isTrue();
	}

	private ArrayNode chain(String... kindValue) {
		ArrayNode chain = mapper.createArrayNode();
		for (int i = 0; i + 1 < kindValue.length; i += 2) {
			ObjectNode level = mapper.createObjectNode();
			level.put("kind", kindValue[i]);
			level.put("value", kindValue[i + 1]);
			chain.add(level);
		}
		return chain;
	}
}
