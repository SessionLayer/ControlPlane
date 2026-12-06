package io.sessionlayer.controlplane.oidc;

import io.sessionlayer.controlplane.authz.Identities;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

@Component
public class IdTokenValidator {

	private static final org.slf4j.Logger LOG = org.slf4j.LoggerFactory.getLogger(IdTokenValidator.class);

	static final String EMAIL_CLAIM = "email";
	static final String EMAIL_VERIFIED_CLAIM = "email_verified";

	private final IdpJwtDecoder decoder;
	private final OidcProperties properties;

	public IdTokenValidator(IdpJwtDecoder decoder, OidcProperties properties) {
		this.decoder = decoder;
		this.properties = properties;
		if (properties.isEnabled() && EMAIL_CLAIM.equals(properties.getIdentityClaim())
				&& !properties.isRequireEmailVerified()) {
			LOG.warn("sessionlayer.oidc.require-email-verified=false: an email the IdP does not mark verified is"
					+ " accepted as an identity. Some IdPs (Microsoft Entra ID among them) let a user or tenant set"
					+ " that address, so restrict who can sign in, or key identities by an immutable claim"
					+ " (identity-claim=sub or oid).");
		}
	}

	public static final class InvalidIdToken extends RuntimeException {

		/** The identity claim the CP is configured to key principals by is absent. */
		public static final String IDENTITY_CLAIM_MISSING = "identity_claim_missing";
		/** {@code identity-claim=email}, and the IdP did not vouch for the address. */
		public static final String EMAIL_NOT_VERIFIED = "email_not_verified";
		/**
		 * The identity cannot name a principal: an email with a character an identifier
		 * may not carry (one that could pass for another address), or a value in the
		 * service-account namespace.
		 */
		public static final String IDENTITY_NOT_ACCEPTED = "identity_not_accepted";

		private final String reason;

		public InvalidIdToken(String message) {
			this(InvalidIdToken.class.getSimpleName(), message);
		}

		public InvalidIdToken(String reason, String message) {
			super(message);
			this.reason = reason;
		}

		/** A stable code for the audit row; the message is for the log. */
		public String reason() {
			return reason;
		}
	}

	public Mono<ResolvedIdentity> validate(String idToken, String expectedNonce) {
		return decoder.decode(idToken).onErrorMap(JwtException.class, e -> new InvalidIdToken(e.getMessage()))
				.map(jwt -> {
					if (expectedNonce != null) {
						String nonce = jwt.getClaimAsString("nonce");
						if (nonce == null || !constantTimeEquals(nonce, expectedNonce)) {
							throw new InvalidIdToken("nonce mismatch");
						}
					}
					return resolve(jwt);
				});
	}

	/**
	 * The principal is the configured identity claim and nothing else. There is no
	 * fallback to {@code sub}: RBAC bindings, pins and audit rows are keyed by the
	 * configured claim, and an opaque {@code sub} standing in for a missing email
	 * would put two namespaces under one name.
	 */
	public ResolvedIdentity resolve(Jwt jwt) {
		return new ResolvedIdentity(identityOf(jwt), extractGroups(jwt), jwt.getSubject());
	}

	/**
	 * The one rule for naming a principal from any IdP-signed token (ID token,
	 * bearer, logout token): the configured claim, required; with
	 * {@code identity-claim=email}, vouched for by {@code email_verified} unless
	 * the opt-out covers its absence, and made only of characters an identifier may
	 * carry ({@link Identities#isAcceptableEmail}). An email is returned folded
	 * ({@link Identities#fold}); any other claim exactly as sent. No claim value
	 * may enter the service-account namespace.
	 *
	 * @throws InvalidIdToken
	 *             with {@link InvalidIdToken#IDENTITY_CLAIM_MISSING},
	 *             {@link InvalidIdToken#EMAIL_NOT_VERIFIED} or
	 *             {@link InvalidIdToken#IDENTITY_NOT_ACCEPTED}
	 */
	public String identityOf(Jwt jwt) {
		String claim = properties.getIdentityClaim();
		String identity = jwt.getClaimAsString(claim);
		if (identity == null || identity.isBlank()) {
			throw new InvalidIdToken(InvalidIdToken.IDENTITY_CLAIM_MISSING, "the token has no '" + claim
					+ "' claim (sessionlayer.oidc.identity-claim); the identity never falls back to 'sub'");
		}
		if (Identities.isReserved(identity)) {
			throw new InvalidIdToken(InvalidIdToken.IDENTITY_NOT_ACCEPTED, "the '" + claim + "' claim starts with '"
					+ Identities.SERVICE_ACCOUNT_PREFIX + "', which only service-account principals may carry");
		}
		if (EMAIL_CLAIM.equals(claim)) {
			requireVerifiedEmail(jwt);
			if (!Identities.isAcceptableEmail(identity)) {
				throw new InvalidIdToken(InvalidIdToken.IDENTITY_NOT_ACCEPTED, "the email is not one address with"
						+ " only identifier characters (RFC 8264 IdentifierClass); it is refused rather than folded");
			}
			return Identities.fold(identity);
		}
		return identity;
	}

	private void requireVerifiedEmail(Jwt jwt) {
		Object asserted = jwt.getClaims().get(EMAIL_VERIFIED_CLAIM);
		if (asserted == null) {
			if (properties.isRequireEmailVerified()) {
				throw new InvalidIdToken(InvalidIdToken.EMAIL_NOT_VERIFIED,
						"the token does not assert email_verified; set sessionlayer.oidc.require-email-verified=false"
								+ " only for an IdP that never sends it");
			}
			return;
		}
		// OIDC Core §5.1 defines a JSON boolean; a few IdPs send the string "true".
		boolean verified = Boolean.TRUE.equals(asserted) || asserted instanceof String s && s.equalsIgnoreCase("true");
		if (!verified) {
			throw new InvalidIdToken(InvalidIdToken.EMAIL_NOT_VERIFIED, "the token asserts email_verified=" + asserted);
		}
	}

	// Platform RBAC reads the same parse as the group snapshot: a claim that
	// asserts nothing usable grants no group-bound platform role.
	private List<String> extractGroups(Jwt jwt) {
		return groupsClaim(jwt.getClaims()).groups();
	}

	/**
	 * The one reading of a validated token's groups claim, shared by the platform
	 * RBAC principal and every group-snapshot capture so "present" and "parsed" can
	 * never disagree. A string is ONE group name and is never split, so a name with
	 * a space or comma cannot become several groups. Anything other than a string
	 * or an array of strings is {@link GroupsClaim.State#MALFORMED}.
	 */
	public GroupsClaim groupsClaim(Map<String, Object> claims) {
		Object raw = claims == null ? null : claims.get(properties.getGroupsClaim());
		if (raw == null) {
			return GroupsClaim.absent();
		}
		if (raw instanceof String single) {
			return GroupsClaim.asserted(single.isBlank() ? List.of() : List.of(single));
		}
		if (raw instanceof Collection<?> values) {
			List<String> groups = new ArrayList<>(values.size());
			for (Object value : values) {
				if (!(value instanceof String group)) {
					return malformed("an array element that is not a string");
				}
				groups.add(group);
			}
			return GroupsClaim.asserted(groups);
		}
		return malformed("neither a string nor an array of strings");
	}

	private GroupsClaim malformed(String why) {
		LOG.warn("the '{}' claim holds {}; the token asserts no groups and the identity's membership becomes "
				+ "unknown", properties.getGroupsClaim(), why);
		return GroupsClaim.malformed();
	}

	private static boolean constantTimeEquals(String a, String b) {
		return java.security.MessageDigest.isEqual(a.getBytes(java.nio.charset.StandardCharsets.UTF_8),
				b.getBytes(java.nio.charset.StandardCharsets.UTF_8));
	}
}
