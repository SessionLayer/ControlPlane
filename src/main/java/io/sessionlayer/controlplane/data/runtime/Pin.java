package io.sessionlayer.controlplane.data.runtime;

import io.sessionlayer.controlplane.data.Uuids;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.springframework.data.annotation.CreatedDate;
import org.springframework.data.annotation.Id;
import org.springframework.data.annotation.LastModifiedDate;
import org.springframework.data.annotation.Version;
import org.springframework.data.relational.core.mapping.Table;

/**
 * {@code kind} is served as {@code PinResource.origin}. The column is not named
 * origin: that is config provenance, which runtime tables do not carry.
 */
@Table(schema = "runtime", name = "pin")
public record Pin(@Id UUID id, String fingerprint, String identity, String sourceCidr, List<String> principals,
		Instant expiresAt, Instant revokedAt, String kind, @Version Long version, @CreatedDate Instant createdAt,
		@LastModifiedDate Instant updatedAt) {

	/** Created through {@code POST /v1/pins}. */
	public static final String KIND_ADMIN = "admin";

	/**
	 * Created by the Control Plane on the Authorize ALLOW that followed an OTP or
	 * device-flow login (FR-AUTH-10).
	 */
	public static final String KIND_AUTO = "auto";

	public static Pin create(String fingerprint, String identity, String sourceCidr, List<String> principals,
			Instant expiresAt) {
		return create(fingerprint, identity, sourceCidr, principals, expiresAt, KIND_ADMIN);
	}

	public static Pin create(String fingerprint, String identity, String sourceCidr, List<String> principals,
			Instant expiresAt, String kind) {
		return new Pin(Uuids.v7(), fingerprint, identity, sourceCidr, principals, expiresAt, null, kind, null, null,
				null);
	}

	/**
	 * New terms for an unrevoked pin, same row. A revoked pin is never reissued:
	 * revocation is final, and a later pin of the key is a new row.
	 */
	public Pin reissued(String sourceCidr, List<String> principals, Instant expiresAt, String kind) {
		if (revokedAt != null) {
			throw new IllegalStateException("a revoked pin is never reissued: " + id);
		}
		return new Pin(id, fingerprint, identity, sourceCidr, principals, expiresAt, null, kind, version, createdAt,
				updatedAt);
	}

	public Pin revoked(Instant at) {
		return new Pin(id, fingerprint, identity, sourceCidr, principals, expiresAt, at, kind, version, createdAt,
				updatedAt);
	}

	public boolean active(Instant now) {
		return revokedAt == null && expiresAt.isAfter(now);
	}

	public boolean auto() {
		return KIND_AUTO.equals(kind);
	}
}
