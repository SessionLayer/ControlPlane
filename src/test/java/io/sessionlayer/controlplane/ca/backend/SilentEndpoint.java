package io.sessionlayer.controlplane.ca.backend;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * A key service that accepts every connection and never answers: no TLS
 * handshake, no response. What a hung or blackholed endpoint looks like to a
 * client whose connect succeeds.
 */
public final class SilentEndpoint implements AutoCloseable {

	private final ServerSocket server;
	private final List<Socket> accepted = new CopyOnWriteArrayList<>();

	public SilentEndpoint() throws IOException {
		this.server = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
		Thread.ofVirtual().name("silent-endpoint").start(() -> {
			try {
				while (true) {
					accepted.add(server.accept());
				}
			} catch (IOException closed) {
				// the endpoint was closed
			}
		});
	}

	public int port() {
		return server.getLocalPort();
	}

	/** Connections accepted so far: one per attempt a client made. */
	public int connections() {
		return accepted.size();
	}

	@Override
	public void close() throws IOException {
		server.close();
		for (Socket socket : accepted) {
			socket.close();
		}
	}
}
