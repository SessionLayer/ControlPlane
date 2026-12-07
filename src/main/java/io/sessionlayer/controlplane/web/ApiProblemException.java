package io.sessionlayer.controlplane.web;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;

public class ApiProblemException extends RuntimeException {

	private final transient ApiProblemType type;
	private final transient Map<String, Object> members;

	public ApiProblemException(ApiProblemType type, String detail) {
		this(type, detail, Map.of());
	}

	private ApiProblemException(ApiProblemType type, String detail, Map<String, Object> members) {
		super(detail);
		this.type = type;
		this.members = members;
	}

	public ApiProblemType type() {
		return type;
	}

	/** RFC 9457 extension members, rendered beside {@code detail}. */
	public Map<String, Object> members() {
		return members;
	}

	/**
	 * This problem with an RFC 9457 extension member. Only for members the contract
	 * defines on this response, so clients can read them without parsing
	 * {@code detail}.
	 */
	public ApiProblemException withMember(String name, Object value) {
		Map<String, Object> extended = new LinkedHashMap<>(members);
		extended.put(name, value);
		return new ApiProblemException(type, getMessage(), Map.copyOf(extended));
	}

	public static ApiProblemException validation(String detail) {
		return new ApiProblemException(ApiProblemType.VALIDATION, detail);
	}

	public static ApiProblemException malformed(String detail) {
		return new ApiProblemException(ApiProblemType.MALFORMED, detail);
	}

	public static ApiProblemException notFound(String kind, UUID id) {
		return new ApiProblemException(ApiProblemType.NOT_FOUND, kind + " " + id + " not found");
	}

	public static ApiProblemException conflict(String detail) {
		return new ApiProblemException(ApiProblemType.CONFLICT, detail);
	}

	public static ApiProblemException tooManyRequests(String detail) {
		return new ApiProblemException(ApiProblemType.TOO_MANY_REQUESTS, detail);
	}

	public static ApiProblemException idempotencyConflict() {
		return new ApiProblemException(ApiProblemType.IDEMPOTENCY_CONFLICT,
				"the Idempotency-Key was reused with a different request");
	}
}
