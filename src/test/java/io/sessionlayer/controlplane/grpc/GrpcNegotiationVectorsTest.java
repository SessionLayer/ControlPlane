package io.sessionlayer.controlplane.grpc;

import static org.assertj.core.api.Assertions.assertThat;

import io.sessionlayer.controlplane.grpc.v1.ProtocolVersion;
import io.sessionlayer.controlplane.protocol.ProtocolVersions;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/**
 * Runs the vendored gRPC negotiation vectors
 * ({@code contracts/conformance/grpc-negotiation-vectors.json}) through this
 * repo's own negotiation code, so a drift between the Control Plane and the
 * contract every other component asserts fails here.
 */
class GrpcNegotiationVectorsTest {

	private static final Path VECTORS = Path.of("contracts/conformance/grpc-negotiation-vectors.json");

	@Test
	void theControlPlaneAdvertisesItsVectorRange() {
		JsonNode row = rows("advertised").filter(r -> "control-plane".equals(r.get("endpoint").stringValue()))
				.findFirst().orElseThrow(() -> new AssertionError("no control-plane row in " + VECTORS));

		assertThat(ProtocolVersions.SUPPORTED_MIN).as(row.get("name").stringValue())
				.isEqualTo(version(row.get("expect").get("min")));
		assertThat(ProtocolVersions.SUPPORTED_MAX).as(row.get("name").stringValue())
				.isEqualTo(version(row.get("expect").get("max")));
	}

	@ParameterizedTest(name = "{0}")
	@MethodSource("windowRows")
	void theWindowRuleKeepsProtocolMinAtTheVectorValue(String name, ProtocolVersion current,
			ProtocolVersion expectMin) {
		assertThat(ProtocolVersions.supportedMin(current)).isEqualTo(expectMin);
	}

	@ParameterizedTest(name = "{0} ({1})")
	@MethodSource("resolveRows")
	void resolutionMatchesTheVectorInEitherOrder(String name, String order, ProtocolVersion[] a, ProtocolVersion[] b,
			Optional<ProtocolVersion> expect) {
		assertThat(VersionNegotiator.highestCommon(a[0], a[1], b[0], b[1])).isEqualTo(expect);
	}

	@Test
	void theVectorsCoverEveryRowKind() {
		assertThat(rows("window").count()).isPositive();
		assertThat(rows("resolve").count()).isPositive();
		assertThat(rows("resolve").filter(r -> "reject".equals(r.get("expect").stringValue())).count()).isPositive();
	}

	static Stream<Arguments> windowRows() {
		return rows("window").map(row -> Arguments.of(row.get("name").stringValue(), version(row.get("current")),
				version(row.get("expect_min"))));
	}

	static Stream<Arguments> resolveRows() {
		List<Arguments> cases = new ArrayList<>();
		rows("resolve").forEach(row -> {
			String name = row.get("name").stringValue();
			ProtocolVersion[] a = range(row.get("a"));
			ProtocolVersion[] b = range(row.get("b"));
			String expect = row.get("expect").stringValue();
			Optional<ProtocolVersion> expected = "reject".equals(expect)
					? Optional.empty()
					: Optional.of(version(row.get("expect")));
			cases.add(Arguments.of(name, "a,b", a, b, expected));
			cases.add(Arguments.of(name, "b,a", b, a, expected));
		});
		return cases.stream();
	}

	private static Stream<JsonNode> rows(String kind) {
		JsonNode rows = vectors().get(kind);
		assertThat(rows).as(kind + " in " + VECTORS).isNotNull();
		List<JsonNode> out = new ArrayList<>();
		rows.forEach(out::add);
		return out.stream();
	}

	private static JsonNode vectors() {
		try {
			return JsonMapper.builder().build().readTree(Files.readString(VECTORS));
		} catch (java.io.IOException e) {
			throw new AssertionError("cannot read " + VECTORS, e);
		}
	}

	private static ProtocolVersion[] range(JsonNode range) {
		return new ProtocolVersion[]{version(range.get("min")), version(range.get("max"))};
	}

	private static ProtocolVersion version(JsonNode text) {
		String[] parts = text.stringValue().split("\\.", -1);
		if (parts.length != 2) {
			throw new AssertionError("not MAJOR.MINOR: " + text);
		}
		return ProtocolVersions.of(Integer.parseInt(parts[0]), Integer.parseInt(parts[1]));
	}
}
