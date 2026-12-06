package io.sessionlayer.controlplane.support;

/**
 * Every container image the integration tests pull, pinned by digest. A tag can
 * be re-pushed and a repository can disappear outright; a digest either
 * resolves to the bytes these tests were written against or fails loudly.
 *
 * <p>
 * Testcontainers rejects a reference carrying both a tag and a digest, so each
 * constant is {@code repository@digest}, with the tag it was resolved from
 * noted beside it. Each digest is the multi-platform index, not one platform's
 * manifest. The sshd test node is built from a Dockerfile and pins its own base
 * image there.
 */
public final class TestImages {

	/** {@code postgres:17-alpine}. */
	public static final String POSTGRES = "postgres@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73";

	private TestImages() {
	}
}
