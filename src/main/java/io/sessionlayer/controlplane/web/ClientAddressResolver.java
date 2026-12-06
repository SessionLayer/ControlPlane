package io.sessionlayer.controlplane.web;

import io.sessionlayer.controlplane.authz.AuditSourceIp;
import io.sessionlayer.controlplane.authz.Cidrs;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/**
 * Decides which address a request speaks for: the TCP peer, unless that peer is
 * a configured trusted proxy, in which case the right-most {@code
 * X-Forwarded-For} hop that is not itself a trusted proxy.
 *
 * <p>
 * Right-most, not left-most: every proxy appends the address it received the
 * connection from, so only the entries appended by proxies we trust are
 * trustworthy. Everything to the left of the first untrusted hop was written by
 * that hop - for the outermost one, the client - and is ignored. Walking from
 * the right is what stops a client from choosing its own address by sending
 * {@code X-Forwarded-For} itself.
 *
 * <p>
 * Every hop must be a plain IP literal (an optional port is tolerated, a scope
 * id is not). A hop that is not one ends the walk at the nearest address a
 * trusted proxy vouched for, so garbage can never be returned as a client
 * address and can never skip past a trusted hop.
 *
 * <p>
 * The resolved address is a deny-only input everywhere it is used (rate-limit
 * buckets, the Basic escape hatch's CIDR gate, device-flow source correlation,
 * the audit {@code source_ip}); it is never positive identity evidence.
 */
public final class ClientAddressResolver {

	/**
	 * Shorter prefixes cover a large part of the address space; no proxy tier needs
	 * that.
	 */
	static final int SHORTEST_IPV4_PREFIX = 8;
	static final int SHORTEST_IPV6_PREFIX = 32;

	private final List<String> trustedProxies;

	/**
	 * @throws IllegalStateException
	 *             if an entry is not a usable CIDR, or is shorter than /8 (IPv4) or
	 *             /32 (IPv6), which would trust most peers and so re-open the
	 *             forged-header hole this model closes
	 */
	public ClientAddressResolver(List<String> trustedProxies) {
		List<String> validated = new ArrayList<>();
		for (String cidr : trustedProxies == null ? List.<String>of() : trustedProxies) {
			validated.add(validate(cidr));
		}
		this.trustedProxies = List.copyOf(validated);
	}

	public List<String> trustedProxies() {
		return trustedProxies;
	}

	public boolean isTrustedProxy(InetAddress address) {
		if (address == null) {
			return false;
		}
		String ip = address.getHostAddress();
		for (String cidr : trustedProxies) {
			try {
				if (Cidrs.contains(cidr, ip)) {
					return true;
				}
			} catch (RuntimeException notComparable) {
				// A scoped link-local peer (fe80::1%2) is not a numeric literal Cidrs
				// accepts: it is not a proxy we were told about, so it is untrusted.
			}
		}
		return false;
	}

	/**
	 * @param peer
	 *            the TCP peer of the connection
	 * @param forwardedFor
	 *            every {@code X-Forwarded-For} field value, in the order received
	 *            (several fields are one comma-separated list, RFC 9110 §5.3)
	 * @return the address the request speaks for; {@code peer} itself when the peer
	 *         is not a trusted proxy or sent no usable header
	 */
	public InetAddress resolve(InetAddress peer, List<String> forwardedFor) {
		if (peer == null || forwardedFor == null || forwardedFor.isEmpty() || !isTrustedProxy(peer)) {
			return peer;
		}
		List<String> hops = new ArrayList<>();
		for (String field : forwardedFor) {
			for (String hop : field.split(",", -1)) {
				hops.add(hop);
			}
		}
		InetAddress nearestTrusted = peer;
		for (int i = hops.size() - 1; i >= 0; i--) {
			InetAddress hop = parseHop(hops.get(i));
			if (hop == null) {
				return nearestTrusted;
			}
			if (!isTrustedProxy(hop)) {
				return hop;
			}
			nearestTrusted = hop;
		}
		// Every hop is a trusted proxy: the request originated inside the proxy
		// tier, and the furthest hop is the best statement of where.
		return nearestTrusted;
	}

	/**
	 * One {@code X-Forwarded-For} element: an IPv4 literal, a bare IPv6 literal, or
	 * either with a port ({@code 192.0.2.1:4711}, {@code [2001:db8::1]:4711}),
	 * which some load balancers append. Anything else - {@code unknown}, an RFC
	 * 7239 obfuscated identifier, a hostname, a scope id - is not an address.
	 */
	static InetAddress parseHop(String raw) {
		String value = raw.trim();
		if (value.startsWith("[")) {
			int close = value.indexOf(']');
			if (close < 0 || !isPortSuffix(value.substring(close + 1), true)) {
				return null;
			}
			value = value.substring(1, close);
			if (value.indexOf(':') < 0) {
				return null; // brackets are IPv6-only
			}
		} else {
			int colon = value.indexOf(':');
			if (colon >= 0 && colon == value.lastIndexOf(':')) {
				// A single colon is never IPv6 (which needs at least two): host:port.
				if (!isPortSuffix(value.substring(colon), false)) {
					return null;
				}
				value = value.substring(0, colon);
			}
		}
		// isCanonicalLiteral trims, so surrounding blanks (e.g. inside brackets) are
		// refused here; a scope id is interface-relative and never comparable.
		if (value.isEmpty() || value.indexOf('%') >= 0 || !value.equals(value.strip())
				|| !AuditSourceIp.isCanonicalLiteral(value)) {
			return null;
		}
		try {
			return InetAddress.ofLiteral(value);
		} catch (IllegalArgumentException notALiteral) {
			return null;
		}
	}

	private static boolean isPortSuffix(String suffix, boolean optional) {
		if (suffix.isEmpty()) {
			return optional;
		}
		if (suffix.charAt(0) != ':' || suffix.length() < 2 || suffix.length() > 6) {
			return false;
		}
		for (int i = 1; i < suffix.length(); i++) {
			char c = suffix.charAt(i);
			if (c < '0' || c > '9') {
				return false;
			}
		}
		return Integer.parseInt(suffix.substring(1)) <= 65535;
	}

	private static String validate(String cidr) {
		if (cidr == null || cidr.isBlank()) {
			throw new IllegalStateException("sessionlayer.web.trusted-proxies has an empty entry");
		}
		String trimmed = cidr.trim();
		try {
			// Both families: a v4 probe short-circuits on a family mismatch and so
			// never range-checks an IPv6 prefix, and vice versa.
			Cidrs.contains(trimmed, "127.0.0.1");
			Cidrs.contains(trimmed, "::1");
		} catch (RuntimeException unusable) {
			throw new IllegalStateException("sessionlayer.web.trusted-proxies entry '" + cidr
					+ "' is not a CIDR (write a single proxy as /32 or /128): " + unusable.getMessage());
		}
		int slash = trimmed.indexOf('/');
		int prefix = Integer.parseInt(trimmed.substring(slash + 1).trim());
		boolean ipv4 = InetAddress.ofLiteral(trimmed.substring(0, slash).trim()) instanceof Inet4Address;
		int shortest = ipv4 ? SHORTEST_IPV4_PREFIX : SHORTEST_IPV6_PREFIX;
		if (prefix < shortest) {
			// 0.0.0.0/1 plus 128.0.0.0/1 is /0 in two lines: refuse the halves too.
			throw new IllegalStateException("sessionlayer.web.trusted-proxies entry '" + cidr
					+ "' trusts too much of the address space (shorter than /" + shortest
					+ "), so almost any client could choose its own address; list only the reverse proxies in"
					+ " front of the Control Plane");
		}
		return trimmed;
	}
}
