package io.sessionlayer.controlplane.groups;

import io.sessionlayer.controlplane.authz.GroupMembership;
import io.sessionlayer.controlplane.grpc.v1.Lock;
import io.sessionlayer.controlplane.grpc.v1.LockEvent;
import io.sessionlayer.controlplane.grpc.v1.LockSnapshot;
import io.sessionlayer.controlplane.grpc.v1.LockTarget;
import io.sessionlayer.controlplane.mtls.MtlsProperties;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

/**
 * Resolves group-targeted locks to identities on the lock feed.
 *
 * <p>
 * The Gateway matches a lock's {@code groups} facet against the groups signed
 * into a session's decision context: the CP's last-known groups at Authorize.
 * That alone cannot express unknown membership, and a context signed before a
 * membership change keeps the old groups. So before a lock event leaves the CP,
 * every group lock in it also names, in its {@code identities} facet, each
 * identity with a live session that the lock covers under the same rules
 * Authorize uses ({@link GroupSnapshotService#classify}): a last-known member,
 * or (stale policy {@code deny}) an identity whose membership is unknown. The
 * Gateway's existing identity match then tears those sessions down and refuses
 * their channels. The stored lock is unchanged; only the wire copy is expanded.
 *
 * <p>
 * Identities without a live session need no entry: their next connect goes
 * through Authorize, which applies the group lock itself. Live sessions are the
 * unended {@code ssh_session} rows. A session whose only access path is
 * break-glass keeps the IdP-independent rule: only its last-known groups count.
 *
 * <p>
 * The expansion is recomputed for every lock event a stream sends, so each
 * periodic resync and every re-sent lock carries the membership current at send
 * time. A database failure fails the stream: the Gateway keeps its deny-set,
 * reconnects and resyncs, rather than receive a group lock without its members.
 */
@Component
public class GroupLockExpansion {

	private static final Logger LOG = LoggerFactory.getLogger(GroupLockExpansion.class);

	private static final String LIVE_IDENTITIES = """
			SELECT s.identity, bool_or(s.access_model <> 'breakglass') AS standing,
			    g.groups, g.asserted_at, g.source,
			    EXISTS (SELECT 1 FROM config.service_account sa WHERE sa.name = s.identity) AS machine
			FROM runtime.ssh_session s
			LEFT JOIN runtime.identity_group_snapshot g ON g.identity = s.identity
			WHERE s.ended_at IS NULL
			GROUP BY s.identity, g.groups, g.asserted_at, g.source""";

	private final DatabaseClient db;
	private final GroupSnapshotService snapshots;
	private final GroupSnapshotProperties properties;
	private final MtlsProperties mtlsProperties;

	public GroupLockExpansion(DatabaseClient db, GroupSnapshotService snapshots, GroupSnapshotProperties properties,
			MtlsProperties mtlsProperties) {
		this.db = db;
		this.snapshots = snapshots;
		this.properties = properties;
		this.mtlsProperties = mtlsProperties;
	}

	/** The event as it should go to a Gateway: group locks carry their members. */
	public Mono<LockEvent> expand(LockEvent event) {
		return switch (event.getEventCase()) {
			case SNAPSHOT -> {
				LockSnapshot snapshot = event.getSnapshot();
				if (snapshot.getLocksList().stream().noneMatch(GroupLockExpansion::targetsGroups)) {
					yield Mono.just(event);
				}
				yield liveMembers().map(live -> {
					LockSnapshot.Builder expanded = snapshot.toBuilder().clearLocks();
					snapshot.getLocksList().forEach(lock -> expanded.addLocks(expand(lock, live)));
					return event.toBuilder().setSnapshot(expanded).build();
				});
			}
			case ADDED -> targetsGroups(event.getAdded())
					? liveMembers().map(live -> event.toBuilder().setAdded(expand(event.getAdded(), live)).build())
					: Mono.just(event);
			default -> Mono.just(event);
		};
	}

	record LiveMember(String identity, GroupMembership membership) {
	}

	private Mono<List<LiveMember>> liveMembers() {
		return Mono.defer(() -> {
			Instant now = Instant.now();
			return db.sql(LIVE_IDENTITIES).map((row, meta) -> {
				String identity = row.get("identity", String.class);
				OffsetDateTime assertedAt = row.get("asserted_at", OffsetDateTime.class);
				GroupSnapshotService.Snapshot snapshot = assertedAt == null
						? null
						: new GroupSnapshotService.Snapshot(row.get("groups", String[].class), assertedAt.toInstant(),
								row.get("source", String.class));
				GroupMembership membership = snapshots.classify(snapshot,
						Boolean.TRUE.equals(row.get("machine", Boolean.class)), now);
				if (!Boolean.TRUE.equals(row.get("standing", Boolean.class))) {
					membership = membership.lastKnownOnly();
				}
				return new LiveMember(identity, membership);
			}).all().collectList();
		}).timeout(mtlsProperties.getRpcTimeout());
	}

	Lock expand(Lock lock, List<LiveMember> live) {
		if (!targetsGroups(lock)) {
			return lock;
		}
		LockTarget target = lock.getTarget();
		Set<String> lockGroups = new TreeSet<>(target.getGroupsList());
		Set<String> named = new TreeSet<>(target.getIdentitiesList());
		List<String> members = new ArrayList<>();
		for (LiveMember member : live) {
			if (named.contains(member.identity())) {
				continue;
			}
			GroupMembership membership = member.membership();
			if (membership.restrictUnknown() || !Collections.disjoint(membership.restrictiveGroups(), lockGroups)) {
				members.add(member.identity());
			}
		}
		if (members.isEmpty()) {
			return lock;
		}
		if (named.size() + members.size() > properties.getMaxLockExpansion()) {
			// A partial list would leave some members' sessions running; the lock
			// goes out fleet-wide instead (deny fails closed). Authorize still applies
			// it exactly to new connects.
			LOG.error(
					"group lock {} covers {} live identities, over sessionlayer.groups.max-lock-expansion={}; "
							+ "sending it to Gateways as a fleet-wide lock until it shrinks",
					lock.getLockId(), named.size() + members.size(), properties.getMaxLockExpansion());
			return lock.toBuilder().setTarget(target.toBuilder().setAll(true)).build();
		}
		members.sort(null);
		return lock.toBuilder().setTarget(target.toBuilder().addAllIdentities(members)).build();
	}

	private static boolean targetsGroups(Lock lock) {
		return lock.hasTarget() && lock.getTarget().getGroupsCount() > 0;
	}
}
