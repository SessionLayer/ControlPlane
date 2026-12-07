package io.sessionlayer.controlplane.web;

import java.net.URI;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;

/**
 * The problem types of the REST contract
 * ({@code contracts/openapi/problems.md}). The generic statuses are
 * {@code about:blank} with the status phrase as title (RFC 9457 §4.2.1); only
 * the two kinds of 422 a client must tell apart have a type of their own. A
 * published type URI is never changed.
 */
public enum ApiProblemType {

	VALIDATION("validation-error", 422, "Invalid configuration"), MALFORMED(null, 400, null), NOT_FOUND(null, 404,
			null), CONFLICT(null, 409, null), IDEMPOTENCY_CONFLICT("idempotency-key-conflict", 422,
					"Idempotency-Key reuse conflict"), TOO_MANY_REQUESTS(null, 429, null);

	static final String BASE = "https://sessionlayer.github.io/problems/";

	private final URI type;
	private final int statusCode;
	private final String title;

	ApiProblemType(String slug, int statusCode, String title) {
		this.type = URI.create(slug == null ? "about:blank" : BASE + slug);
		this.statusCode = statusCode;
		this.title = title == null ? HttpStatus.valueOf(statusCode).getReasonPhrase() : title;
	}

	public URI type() {
		return type;
	}

	public String typeUri() {
		return type.toString();
	}

	public HttpStatusCode status() {
		return HttpStatusCode.valueOf(statusCode);
	}

	public String title() {
		return title;
	}
}
