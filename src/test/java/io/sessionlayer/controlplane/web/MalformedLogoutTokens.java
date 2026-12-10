package io.sessionlayer.controlplane.web;

import java.util.List;

/**
 * Logout tokens that are no JWT the identity provider signed, in the shapes a
 * client of the public back-channel logout route can post: blank, not a JWT,
 * parts that do not decode, unsigned, signed by no key, encrypted.
 */
final class MalformedLogoutTokens {

	/** Unsigned: {@code alg: none}. */
	static final String UNSIGNED = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.";

	/** An RS256 header and empty claims under a signature no key made. */
	static final String FORGED = "eyJhbGciOiJSUzI1NiJ9.e30.AAAA";

	/** Five parts: an encrypted JWT, which is never a logout token. */
	static final String ENCRYPTED = "eyJhbGciOiJSU0EtT0FFUCIsImVuYyI6IkEyNTZHQ00ifQ.a.b.c.d";

	private MalformedLogoutTokens() {
	}

	static List<String> all() {
		return List.of("", " ", "not-a-jwt", "eyJhbGciOiJu", "a.b.c", "..", "{}", UNSIGNED, FORGED, ENCRYPTED);
	}
}
