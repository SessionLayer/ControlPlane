package io.sessionlayer.controlplane.authz;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

/**
 * What the Control Plane knows about an identity's IdP groups at decision time.
 * Never taken from a Gateway: it comes from the CP's own per-identity snapshot
 * of the groups the IdP asserted at the identity's last OIDC login.
 *
 * <p>
 * The two sides of a decision read it differently (D26: allow may fail open,
 * deny must fail closed):
 * <ul>
 * <li>an allow selects by group only on a {@link Status#FRESH} assertion
 * ({@link #allowGroups()});</li>
 * <li>a deny rule, a lock and a session-limit policy select by the last-known
 * groups ({@link #restrictiveGroups()}), and, when {@link #restrictUnknown()}
 * is set, by ANY group they name: unknown membership is treated as
 * membership.</li>
 * </ul>
 *
 * @param status
 *            how current the membership is
 * @param groups
 *            the last groups the IdP asserted; empty when
 *            {@link Status#MISSING} or {@link Status#NONE}
 * @param assertedAt
 *            when the IdP asserted {@code groups}; null when nothing was
 *            asserted
 * @param source
 *            where the assertion was captured (a snapshot source name); null
 *            when nothing was asserted
 * @param restrictUnknown
 *            true when the membership is unknown (stale or missing) and the
 *            stale policy says unknown membership must satisfy group-targeted
 *            denies, locks and session limits
 */
public record GroupMembership(Status status, Set<String> groups, Instant assertedAt, String source,
		boolean restrictUnknown) {

	public enum Status {
		/** Asserted by the IdP within the snapshot TTL. */
		FRESH,
		/** Asserted, but longer ago than the snapshot TTL: membership is unknown. */
		STALE,
		/** Never asserted for this identity: membership is unknown. */
		MISSING,
		/**
		 * A machine identity (a service account): it has no IdP groups by definition,
		 * so its membership is known to be empty.
		 */
		NONE
	}

	public GroupMembership {
		if (status == null) {
			throw new IllegalArgumentException("a group membership needs a status");
		}
		groups = groups == null ? Set.of() : Set.copyOf(groups);
		restrictUnknown = restrictUnknown && (status == Status.STALE || status == Status.MISSING);
	}

	/**
	 * A freshly asserted membership, for the evaluator's own tests. Package-private
	 * on purpose: production code gets membership only from a
	 * {@link GroupMembershipSource}, never by declaring a list fresh.
	 */
	static GroupMembership known(Collection<String> groups) {
		return new GroupMembership(Status.FRESH, groups == null ? Set.of() : Set.copyOf(groups), null, null, false);
	}

	/** A machine identity: definitively no groups. */
	public static GroupMembership none() {
		return new GroupMembership(Status.NONE, Set.of(), null, null, false);
	}

	/** True when the CP cannot vouch for the identity's current groups. */
	public boolean unknown() {
		return status == Status.STALE || status == Status.MISSING;
	}

	/** The groups an allow may select on: only a fresh assertion counts. */
	public Set<String> allowGroups() {
		return status == Status.FRESH ? groups : Set.of();
	}

	/**
	 * The groups a deny, lock or limit selects on before the unknown rule: the
	 * last-known assertion, however old. An old "member" is still matched; only an
	 * old "not a member" is in doubt, and {@link #restrictUnknown()} covers it.
	 */
	public Set<String> restrictiveGroups() {
		return groups;
	}

	/** The groups sorted, for the signed decision context and audit. */
	public List<String> sortedRestrictiveGroups() {
		return List.copyOf(new TreeSet<>(groups));
	}

	/**
	 * The same membership with the unknown rule switched off: only last-known
	 * groups count. Used for break-glass, which must not depend on the IdP, and to
	 * tell whether unknown membership was what caused a deny.
	 */
	public GroupMembership lastKnownOnly() {
		return restrictUnknown ? new GroupMembership(status, groups, assertedAt, source, false) : this;
	}

	/** The status as written to audit detail and metrics. */
	public String label() {
		return switch (status) {
			case FRESH -> "fresh";
			case STALE -> "stale";
			case MISSING -> "missing";
			case NONE -> "machine";
		};
	}
}
