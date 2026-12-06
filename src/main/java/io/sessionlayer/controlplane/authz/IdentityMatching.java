package io.sessionlayer.controlplane.authz;

import java.util.List;

/**
 * How this deployment compares an identity an administrator wrote (a role
 * binding, a policy or deny-rule selector, a lock, an approver, a search
 * filter) with a principal. It follows
 * {@code sessionlayer.oidc.identity-claim}: only email identities are folded
 * ({@link Identities#fold}); a {@code sub}, an object id or any other claim is
 * opaque and compared exactly.
 *
 * <p>
 * Two directions, so a fold can only ever widen a restriction: {@link #names}
 * grants (a binding, an allow rule, an approver list) and never folds the
 * principal, so a principal compared exactly (a service account, the Basic
 * escape hatch's username) gains nothing from another spelling; {@link #mayBe}
 * restricts (a lock, a deny rule, a limit, separation of duties) and folds both
 * sides.
 */
public enum IdentityMatching {

	/** {@code identity-claim=email}: email identities are case- and NFC-folded. */
	EMAIL,
	/** Any other identity claim: every identity is compared exactly. */
	EXACT;

	public static IdentityMatching forIdentityClaim(String identityClaim) {
		return "email".equals(identityClaim) ? EMAIL : EXACT;
	}

	/** Refusal reason: the identity cannot name a principal here. */
	public static final String NOT_ACCEPTED = "identity_not_accepted";
	/**
	 * Refusal reason: a service-account principal from a source that names people.
	 */
	public static final String SERVICE_ACCOUNT_NOT_ALLOWED = "service_account_not_allowed";

	/**
	 * The stored and compared spelling of an identity: folded in email mode; in
	 * either mode the service-account prefix is spelled {@code sa:}.
	 */
	public String canonical(String identity) {
		return this == EMAIL ? Identities.fold(identity) : Identities.namespaced(identity);
	}

	/**
	 * Why a credential's identity cannot become a principal, or {@code null} if it
	 * can. Checked before any fold, wherever an identity enters: an email (in email
	 * mode) must be one sign-in would accept
	 * ({@link Identities#isAcceptableEmail}); a service-account principal must be
	 * spelled {@code sa:<name>} and come from a source an operator designates for
	 * machines.
	 *
	 * @param machines
	 *            whether this source may name a service account
	 */
	public String refusal(String identity, boolean machines) {
		if (identity == null || identity.isBlank()) {
			return NOT_ACCEPTED;
		}
		if (Identities.isReserved(identity)) {
			if (!machines) {
				return SERVICE_ACCOUNT_NOT_ALLOWED;
			}
			return identity.startsWith(Identities.SERVICE_ACCOUNT_PREFIX)
					&& identity.length() > Identities.SERVICE_ACCOUNT_PREFIX.length() ? null : NOT_ACCEPTED;
		}
		if (this == EMAIL && identity.indexOf('@') >= 0 && !Identities.isAcceptableEmail(identity)) {
			return NOT_ACCEPTED;
		}
		return null;
	}

	/**
	 * Every stored spelling a search for this value should find: the value as typed
	 * (a Basic or service-account actor is stored exactly) and its canonical form
	 * (a person is stored canonical).
	 */
	public List<String> spellings(String value) {
		String canonical = canonical(value);
		return value.equals(canonical) ? List.of(value) : List.of(value, canonical);
	}

	/** Grant side: does the configured value name this principal? */
	public boolean names(String configured, String principal) {
		if (configured == null || principal == null) {
			return false;
		}
		return configured.equals(principal) || this == EMAIL && Identities.isAcceptableEmail(configured)
				&& Identities.fold(configured).equals(principal);
	}

	/**
	 * Restricting side: could the configured value and this principal be one
	 * person?
	 */
	public boolean mayBe(String configured, String principal) {
		if (configured == null || principal == null) {
			return false;
		}
		return configured.equals(principal) || canonical(configured).equals(canonical(principal));
	}
}
