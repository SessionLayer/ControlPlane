package io.sessionlayer.controlplane.web;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.web.server.adapter.ForwardedHeaderTransformer;

/**
 * The only place a forwarding header is read. Installed under the well-known
 * bean name, so it runs once per request before any filter or handler.
 *
 * <p>
 * From a peer that is not a configured trusted proxy every {@code Forwarded}
 * and {@code X-Forwarded-*} header is removed unread: the request keeps its TCP
 * peer as its address and its own URI. From a trusted proxy, the remote address
 * becomes the {@link ClientAddressResolver resolved} client - a resolved
 * {@link InetSocketAddress}, so {@code getAddress()} is never {@code null} for
 * it - and scheme, host and port are taken from {@code X-Forwarded-Proto},
 * {@code -Host} and {@code -Port}. The standard {@code Forwarded} header and
 * {@code X-Forwarded-Prefix} are never honoured: a proxy that appends to
 * {@code X-Forwarded-For} but passes a client's {@code Forwarded} through would
 * otherwise hand the client its choice of address.
 */
public final class TrustedProxyForwardedHeaderTransformer extends ForwardedHeaderTransformer {

	private final ClientAddressResolver resolver;
	private final ForwardedHeaderTransformer stripper = new ForwardedHeaderTransformer();

	public TrustedProxyForwardedHeaderTransformer(ClientAddressResolver resolver) {
		super(false);
		this.resolver = resolver;
		this.stripper.setRemoveOnly(true);
	}

	@Override
	public ServerHttpRequest apply(ServerHttpRequest request) {
		if (!hasForwardedHeaders(request)) {
			return request;
		}
		InetSocketAddress peer = request.getRemoteAddress();
		InetAddress peerAddress = peer == null ? null : peer.getAddress();
		if (!resolver.isTrustedProxy(peerAddress)) {
			return stripper.apply(request);
		}
		InetAddress client = resolver.resolve(peerAddress, request.getHeaders().get("X-Forwarded-For"));
		// super applies X-Forwarded-Proto/Host/Port and removes every forwarding
		// header; the left-most X-Forwarded-For entry it would install as the
		// remote address is client-written, so it is replaced.
		return super.apply(request).mutate().remoteAddress(new InetSocketAddress(client, 0)).build();
	}
}
