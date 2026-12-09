package io.sessionlayer.controlplane.support;

import org.testcontainers.utility.DockerImageName;

/**
 * Every container image the integration tests pull, pinned by digest. A tag can
 * be re-pushed and a repository can disappear outright; a digest either
 * resolves to the bytes these tests were written against or fails loudly.
 *
 * <p>
 * Each image is pulled from the project's mirror,
 * {@code ghcr.io/sessionlayer/mirror}, which holds a copy of every upstream
 * image at its upstream digest (Gateway's {@code .github/mirror-images.txt}
 * lists them), so an upstream deletion or rate limit cannot break the tests. To
 * move a pin, add the new digest there first.
 *
 * <p>
 * Testcontainers rejects a reference carrying both a tag and a digest, so each
 * constant is {@code ghcr.io/sessionlayer/mirror@digest}, with the upstream tag
 * it was resolved from and the mirror's tag for it noted beside it. Each digest
 * is the multi-platform index, not one platform's manifest. The sshd test node
 * is built from a Dockerfile and pins its own base image there.
 */
public final class TestImages {

	/**
	 * {@code postgres:17-alpine}; the mirror's
	 * {@code postgres-17-alpine-f9cf3e1f0066}.
	 */
	public static final String POSTGRES = "ghcr.io/sessionlayer/mirror@sha256:f9cf3e1f0066f0eb0c48707d864f0ac5941e9ff454a072077d97a4d278d07d73";

	/**
	 * {@code chrislusf/seaweedfs}, weed 4.56: an S3 gateway with Object Lock, the
	 * WORM store the recording tests run against. Published for linux/amd64 only.
	 * The mirror's {@code chrislusf-seaweedfs-4.56-01e431db4f26}.
	 */
	public static final String SEAWEEDFS = "ghcr.io/sessionlayer/mirror@sha256:01e431db4f26c46be5c9a038e52931e7a067066b4d1fa3cbf08f720481f8466d";

	/**
	 * {@code nsmithuk/local-kms:3}: the KMS the {@code aws_kms} tests run against.
	 * The mirror's {@code nsmithuk-local-kms-3-360d7377b6f3}.
	 */
	public static final String LOCAL_KMS = "ghcr.io/sessionlayer/mirror@sha256:360d7377b6f3687c89a622236791e4fa3f7316366267b437829edbdfa8a5fc60";

	/**
	 * {@code prom/prometheus:v3.16.0}: scrapes the metrics endpoint with its native
	 * OAuth 2.0 client, as the metrics reference tells operators to. The mirror's
	 * {@code prom-prometheus-v3.16.0-e04987641b57}.
	 */
	public static final String PROMETHEUS = "ghcr.io/sessionlayer/mirror@sha256:e04987641b57704f408e31f6373ba4138ecf27cb4a165d24aabb6c38fddd0f06";

	/**
	 * {@code hashicorp/vault:2.2.2}: one of the two SSH secrets engines the
	 * {@code vault} CA backend is tested against. The mirror's
	 * {@code hashicorp-vault-2.2.2-dfa48c2fa2b0}.
	 */
	public static final String VAULT = "ghcr.io/sessionlayer/mirror@sha256:dfa48c2fa2b0099ccb47681ec5c4804bf5aec9d6879ecfee07ad4b92a5427ad6";

	/**
	 * {@code openbao/openbao:2.7.3}: the other. The mirror's
	 * {@code openbao-openbao-2.7.3-ba4b133eb958}.
	 */
	public static final String OPENBAO = "ghcr.io/sessionlayer/mirror@sha256:ba4b133eb9586630024e71a617e66f37f29cc3534cdd46a6233e098ceded8dc9";

	/**
	 * {@code nagyesta/lowkey-vault:7.4.30}: the Key Vault the
	 * {@code azure_keyvault} tests run against. Published for linux/amd64 only. The
	 * mirror's {@code nagyesta-lowkey-vault-7.4.30-21a8e8430308}.
	 */
	public static final String LOWKEY_VAULT = "ghcr.io/sessionlayer/mirror@sha256:21a8e84303082a26054c4b82b0fb86621b5c77e8363709d5f3741c2176e1c9bf";

	/**
	 * {@code nagyesta/assumed-identity:2.2.105}: the managed-identity token
	 * endpoint those tests take their tokens from. The mirror's
	 * {@code nagyesta-assumed-identity-2.2.105-e30bc0c9edbf}.
	 */
	public static final String ASSUMED_IDENTITY = "ghcr.io/sessionlayer/mirror@sha256:e30bc0c9edbf89dae7faf2be00d08c87990b86b728b809937137a720586e6cda";

	/**
	 * {@link #POSTGRES} for the Postgres module, which accepts only an image it
	 * knows by name: the mirror's copy is declared a substitute for
	 * {@code postgres}.
	 */
	public static DockerImageName postgres() {
		return DockerImageName.parse(POSTGRES).asCompatibleSubstituteFor("postgres");
	}

	private TestImages() {
	}
}
