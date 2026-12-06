package io.sessionlayer.controlplane.groups;

import java.time.Duration;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Component;

/**
 * Warns at startup when group-targeted denies, locks or session limits exist
 * but the Control Plane cannot vouch for most identities' groups.
 *
 * <p>
 * Unknown membership fails closed: a group deny, lock or limit applies to every
 * identity without a fresh snapshot. Right after group support is enabled the
 * snapshot table is empty, so every such rule applies to everyone until each
 * user signs in, and every group lock tears down every live session of a user
 * who has not. This says so in the log before the first user is surprised.
 */
@Component
public class GroupSnapshotStartupCheck {

	private static final Logger LOG = LoggerFactory.getLogger(GroupSnapshotStartupCheck.class);

	// CASE rather than AND: Postgres does not promise to evaluate jsonb_typeof
	// before jsonb_array_length, which throws on a non-array.
	private static final String COUNTS = """
			SELECT
			  (SELECT count(*) FROM config.dp_rule WHERE effect <> 'allow' AND CASE
			      WHEN jsonb_typeof(identity_selector -> 'groups') = 'array'
			      THEN jsonb_array_length(identity_selector -> 'groups') > 0 ELSE false END) AS group_denies,
			  (SELECT count(*) FROM runtime.access_lock WHERE (expires_at IS NULL OR expires_at > :now) AND (CASE
			      WHEN jsonb_typeof(target_selector -> 'groups') = 'array'
			      THEN jsonb_array_length(target_selector -> 'groups') > 0 ELSE false END
			      OR jsonb_typeof(target_selector -> 'group') = 'string')) AS group_locks,
			  (SELECT count(*) FROM config.session_limit_policy WHERE CASE
			      WHEN jsonb_typeof(identity_selector -> 'groups') = 'array'
			      THEN jsonb_array_length(identity_selector -> 'groups') > 0 ELSE false END) AS group_limits,
			  (SELECT count(*) FROM runtime.identity_group_snapshot) AS snapshots,
			  (SELECT count(*) FROM runtime.identity_group_snapshot
			      WHERE invalidated_at IS NULL AND asserted_at > :freshAfter) AS fresh""";

	private final DatabaseClient db;
	private final GroupSnapshotProperties properties;

	public GroupSnapshotStartupCheck(DatabaseClient db, GroupSnapshotProperties properties) {
		this.db = db;
		this.properties = properties;
	}

	record Counts(long groupDenies, long groupLocks, long groupLimits, long snapshots, long fresh) {
	}

	@EventListener(ApplicationReadyEvent.class)
	public void check() {
		Instant now = Instant.now();
		try {
			Counts counts = db.sql(COUNTS).bind("now", now).bind("freshAfter", now.minus(properties.getSnapshotTtl()))
					.map((row, meta) -> new Counts(count(row.get("group_denies", Long.class)),
							count(row.get("group_locks", Long.class)), count(row.get("group_limits", Long.class)),
							count(row.get("snapshots", Long.class)), count(row.get("fresh", Long.class))))
					.one().block(Duration.ofSeconds(30));
			String warning = counts == null ? null : warning(counts, properties.getStalePolicy());
			if (warning != null) {
				LOG.warn(warning);
			}
		} catch (RuntimeException failure) {
			LOG.warn("could not check group snapshot coverage at startup: {}", failure.toString());
		}
	}

	/**
	 * The warning to log, or null when there is nothing to warn about: no
	 * group-targeted restriction, or at least half the snapshots are fresh.
	 */
	static String warning(Counts counts, GroupSnapshotProperties.StalePolicy policy) {
		long restrictive = counts.groupDenies() + counts.groupLocks() + counts.groupLimits();
		boolean mostlyFresh = counts.snapshots() > 0 && counts.fresh() * 2 >= counts.snapshots();
		if (restrictive == 0 || mostlyFresh) {
			return null;
		}
		String coverage = counts.snapshots() == 0
				? "no identity has an IdP group snapshot yet"
				: counts.fresh() + " of " + counts.snapshots() + " IdP group snapshots are fresh";
		String effect = policy == GroupSnapshotProperties.StalePolicy.DENY
				? "Unknown membership fails closed: these apply to every identity without a fresh snapshot, and a "
						+ "group lock tears down such identities' live sessions, until each user signs in through "
						+ "OIDC with a token that carries the groups claim."
				: "Under stale-policy last-known these apply only to last-known members, and group allows match no "
						+ "one without a fresh snapshot.";
		return "group-targeted restrictions exist (" + counts.groupDenies() + " deny rules, " + counts.groupLocks()
				+ " locks, " + counts.groupLimits() + " session-limit policies) but " + coverage + ". " + effect;
	}

	private static long count(Long value) {
		return value == null ? 0 : value;
	}
}
