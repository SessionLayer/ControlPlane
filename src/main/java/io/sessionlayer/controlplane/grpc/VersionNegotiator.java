package io.sessionlayer.controlplane.grpc;

import io.sessionlayer.controlplane.grpc.v1.ProtocolVersion;
import io.sessionlayer.controlplane.protocol.ProtocolVersions;
import java.util.Optional;

public final class VersionNegotiator {

	private VersionNegotiator() {
	}

	public static Optional<ProtocolVersion> highestCommon(ProtocolVersion clientMin, ProtocolVersion clientMax,
			ProtocolVersion serverMin, ProtocolVersion serverMax) {
		if (!isRange(clientMin, clientMax) || !isRange(serverMin, serverMax)) {
			return Optional.empty();
		}
		ProtocolVersion low = higher(clientMin, serverMin);
		ProtocolVersion high = lower(clientMax, serverMax);
		return compare(low, high) <= 0 ? Optional.of(high) : Optional.empty();
	}

	public static int compare(ProtocolVersion a, ProtocolVersion b) {
		return ProtocolVersions.compare(a, b);
	}

	// A range is inclusive and within one major (common.proto). One that spans
	// majors shares no version with anything, whatever the other side advertises:
	// clipping it against a same-major peer would otherwise "resolve" a range no
	// release can implement. An inverted range is empty.
	private static boolean isRange(ProtocolVersion min, ProtocolVersion max) {
		return min.getMajor() == max.getMajor() && compare(min, max) <= 0;
	}

	private static ProtocolVersion higher(ProtocolVersion a, ProtocolVersion b) {
		return compare(a, b) >= 0 ? a : b;
	}

	private static ProtocolVersion lower(ProtocolVersion a, ProtocolVersion b) {
		return compare(a, b) <= 0 ? a : b;
	}
}
