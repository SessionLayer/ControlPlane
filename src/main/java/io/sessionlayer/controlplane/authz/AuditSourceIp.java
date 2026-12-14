package io.sessionlayer.controlplane.authz;

import java.net.InetAddress;

/**
 * Strict literal validator for the audit {@code source_ip} column, matching
 * Postgres {@code ::inet} (the {@code runtime.is_ip_or_cidr} CHECK) exactly.
 * Never does a DNS lookup, so it is safe on the reactive event loop.
 *
 * <p>
 * The audit writer keeps only values this accepts and nulls the rest: a value
 * {@code ::inet} rejects would fail the INSERT's CHECK and roll back the
 * enclosing transaction, turning a successful connect into a deny, or silently
 * losing the decision-log row on the deny path. {@link Cidrs} (the source-IP
 * deny-only reducer) is intentionally NOT tightened here: its leniency has its
 * own fail-closed semantics.
 */
public final class AuditSourceIp {

	private AuditSourceIp() {
	}

	public static boolean isCanonicalLiteral(String value) {
		if (value == null) {
			return false;
		}
		String trimmed = value.trim();
		if (trimmed.isEmpty()) {
			return false;
		}
		return trimmed.indexOf(':') >= 0 ? parsesAsLiteral(trimmed) : isDottedQuadIpv4(trimmed);
	}

	private static boolean parsesAsLiteral(String value) {
		try {
			InetAddress.ofLiteral(value);
			return true;
		} catch (IllegalArgumentException notALiteral) {
			return false;
		}
	}

	private static boolean isDottedQuadIpv4(String value) {
		String[] octets = value.split("\\.", -1);
		if (octets.length != 4) {
			return false;
		}
		for (String octet : octets) {
			int length = octet.length();
			if (length < 1 || length > 3) {
				return false;
			}
			if (length > 1 && octet.charAt(0) == '0') {
				return false;
			}
			int parsed = 0;
			for (int i = 0; i < length; i++) {
				char c = octet.charAt(i);
				if (c < '0' || c > '9') {
					return false;
				}
				parsed = parsed * 10 + (c - '0');
			}
			if (parsed > 255) {
				return false;
			}
		}
		return true;
	}
}
