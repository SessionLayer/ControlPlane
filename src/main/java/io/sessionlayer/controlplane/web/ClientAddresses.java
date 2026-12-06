package io.sessionlayer.controlplane.web;

import io.sessionlayer.controlplane.authz.AuditSourceIp;
import java.net.InetSocketAddress;
import org.springframework.web.server.ServerWebExchange;

/**
 * The one way request code reads the client address: the remote address as
 * {@link TrustedProxyForwardedHeaderTransformer} left it, as an IP literal that
 * fits every {@code ::inet} column ({@code source_ip},
 * {@code approver_source_ip}, the audit row), or {@code null} when there is
 * none.
 *
 * <p>
 * An unresolved remote address is {@code null}, never its host string: that
 * string is whatever some header said. A scoped link-local address is
 * {@code null} too, since its scope id is interface-relative and Postgres
 * rejects it.
 */
public final class ClientAddresses {

	private ClientAddresses() {
	}

	public static String sourceIp(ServerWebExchange exchange) {
		InetSocketAddress remote = exchange.getRequest().getRemoteAddress();
		if (remote == null || remote.getAddress() == null) {
			return null;
		}
		String ip = remote.getAddress().getHostAddress();
		return ip.indexOf('%') < 0 && AuditSourceIp.isCanonicalLiteral(ip) ? ip : null;
	}
}
