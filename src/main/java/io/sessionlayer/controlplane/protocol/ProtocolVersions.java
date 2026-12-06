package io.sessionlayer.controlplane.protocol;

import io.sessionlayer.controlplane.grpc.v1.ProtocolVersion;

public final class ProtocolVersions {

	public static final int MAJOR = 1;
	public static final int MINOR = 1;

	public static final ProtocolVersion CURRENT = of(MAJOR, MINOR);

	/**
	 * The first version of the GA line (VERSIONING.md §4). 1.0 was the pre-mTLS
	 * surface and is retired: a 1.0 peer holds no client certificate, so it could
	 * negotiate and then call nothing. No version below this is supported.
	 */
	public static final ProtocolVersion GA_BASELINE = of(1, 1);

	/**
	 * Inclusive lowest supported version: one minor back for the N-1 window, never
	 * below {@link #GA_BASELINE}. At 1.1 the window is just 1.1; it first reaches
	 * an older peer at 1.2.
	 */
	public static final ProtocolVersion SUPPORTED_MIN = supportedMin(CURRENT);

	public static final ProtocolVersion SUPPORTED_MAX = CURRENT;

	private ProtocolVersions() {
	}

	public static ProtocolVersion of(int major, int minor) {
		return ProtocolVersion.newBuilder().setMajor(major).setMinor(minor).build();
	}

	/**
	 * The {@code protocol_min} of a component whose protocol is at {@code current}:
	 * {@code max(GA_BASELINE, current - 1 minor)}. A new major starts its own
	 * window at its .0, because majors never interoperate.
	 */
	public static ProtocolVersion supportedMin(ProtocolVersion current) {
		ProtocolVersion previousMinor = current.getMinor() == 0
				? current
				: of(current.getMajor(), current.getMinor() - 1);
		return compare(previousMinor, GA_BASELINE) < 0 ? GA_BASELINE : previousMinor;
	}

	/**
	 * Orders versions by major, then minor. Both are unsigned on the wire
	 * ({@code uint32}), so they compare unsigned.
	 */
	public static int compare(ProtocolVersion a, ProtocolVersion b) {
		int byMajor = Integer.compareUnsigned(a.getMajor(), b.getMajor());
		return byMajor != 0 ? byMajor : Integer.compareUnsigned(a.getMinor(), b.getMinor());
	}

	public static String display(ProtocolVersion version) {
		return Integer.toUnsignedString(version.getMajor()) + "." + Integer.toUnsignedString(version.getMinor());
	}
}
