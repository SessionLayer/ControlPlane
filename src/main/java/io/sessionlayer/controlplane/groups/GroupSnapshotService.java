package io.sessionlayer.controlplane.groups;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.authz.GroupMembership;
import io.sessionlayer.controlplane.authz.GroupMembershipSource;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.data.runtime.AccessLockRepository;
import io.sessionlayer.controlplane.grpc.LockFeedHub;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;
import tools.jackson.databind.JsonNode;

/**
 * The Control Plane's per-identity IdP group snapshot: the single source of
 * group membership for SSH authorization.
 *
 * <p>
 * A snapshot is captured from a validated token of the configured IdP at every
 * OIDC sign-in the Control Plane sees ({@link GroupSnapshotSource}). It records
 * the groups, when the IdP asserted them (the token's {@code iat}) and where it
 * was captured. Captures are monotonic: an assertion older than the stored one
 * never replaces it, so replaying an old token cannot roll membership back.
 * Every capture that changes the row is audited
 * ({@code groups.snapshot.capture}) in the same transaction as the write.
 *
 * <p>
 * Freshness is the assertion's age against {@code snapshot-ttl}. Identities
 * that are registered service accounts have no IdP groups by definition
 * ({@link GroupMembership.Status#NONE}); any other identity without a snapshot
 * has unknown membership ({@link GroupMembership.Status#MISSING}).
 */
@Service
public class GroupSnapshotService implements GroupMembershipSource {

	static final String CAPTURE_ACTION = "groups.snapshot.capture";

	private static final Logger LOG = LoggerFactory.getLogger(GroupSnapshotService.class);

	// A Dashboard re-presents the same groups on every token refresh.
	// Rewriting the row (and auditing it) for each would turn a sign-in into
	// an audit stream, so a bearer whose groups are unchanged only refreshes
	// an assertion at least this old. Bounded by a quarter of the TTL so a
	// short TTL is never outrun.
	private static final Duration BEARER_REFRESH_GRANULARITY = Duration.ofHours(1);

	private static final int BEARER_CACHE_SIZE = 4096;
	private static final int AUDIT_GROUPS_MAX_CHARS = 2048;

	private static final String SELECT_SNAPSHOT = """
			SELECT groups, asserted_at, source FROM runtime.identity_group_snapshot WHERE identity = :identity""";

	// prev and the upsert see the same statement snapshot, so prev is the row
	// as it was before this capture. The WHERE keeps captures monotonic in
	// asserted_at and skips a rewrite that would change nothing but a recent
	// timestamp.
	private static final String CAPTURE = """
			WITH prev AS (
			    SELECT groups FROM runtime.identity_group_snapshot WHERE identity = :identity
			), upsert AS (
			    INSERT INTO runtime.identity_group_snapshot AS s
			        (identity, groups, asserted_at, captured_at, source, subject)
			    VALUES (:identity, :groups, :assertedAt, :capturedAt, :source, :subject)
			    ON CONFLICT (identity) DO UPDATE SET groups = EXCLUDED.groups, asserted_at = EXCLUDED.asserted_at,
			        captured_at = EXCLUDED.captured_at, source = EXCLUDED.source, subject = EXCLUDED.subject,
			        version = s.version + 1, updated_at = EXCLUDED.captured_at
			    WHERE s.asserted_at < EXCLUDED.asserted_at
			        AND (s.groups IS DISTINCT FROM EXCLUDED.groups OR s.asserted_at <= :refreshBefore)
			    RETURNING 1
			)
			SELECT (SELECT count(*) FROM upsert) AS written, (SELECT groups FROM prev) AS previous,
			    EXISTS (SELECT 1 FROM prev) AS existed""";

	private final DatabaseClient db;
	private final TransactionalOperator tx;
	private final AuditEventStore audit;
	private final ServiceAccountRepository serviceAccounts;
	private final AccessLockRepository accessLocks;
	private final LockFeedHub lockFeedHub;
	private final GroupSnapshotProperties properties;

	// identity -> the newest bearer assertion this replica has already handled, so
	// an unchanged token re-presented on every REST call costs no database write.
	private final Map<String, BearerSeen> bearerSeen = new LinkedHashMap<>(256, 0.75f, true) {
		@Override
		protected boolean removeEldestEntry(Map.Entry<String, BearerSeen> eldest) {
			return size() > BEARER_CACHE_SIZE;
		}
	};

	private record BearerSeen(Instant assertedAt, Set<String> groups) {
	}

	public GroupSnapshotService(DatabaseClient db, TransactionalOperator tx, AuditEventStore audit,
			ServiceAccountRepository serviceAccounts, AccessLockRepository accessLocks, LockFeedHub lockFeedHub,
			GroupSnapshotProperties properties) {
		this.db = db;
		this.tx = tx;
		this.audit = audit;
		this.serviceAccounts = serviceAccounts;
		this.accessLocks = accessLocks;
		this.lockFeedHub = lockFeedHub;
		this.properties = properties;
	}

	@Override
	public Mono<GroupMembership> membership(String identity, Instant now) {
		if (identity == null || identity.isBlank()) {
			return Mono.just(classify(null, false, now));
		}
		return db.sql(SELECT_SNAPSHOT).bind("identity", identity)
				.map((row, meta) -> new Snapshot(row.get("groups", String[].class),
						instant(row.get("asserted_at", OffsetDateTime.class)), row.get("source", String.class)))
				.one().map(snapshot -> classify(snapshot, false, now)).switchIfEmpty(Mono.defer(() -> serviceAccounts
						.findByName(identity).hasElement().map(machine -> classify(null, machine, now))));
	}

	/** A stored snapshot row, as the lock-feed expansion also reads it. */
	record Snapshot(String[] groups, Instant assertedAt, String source) {
	}

	/**
	 * The one place membership semantics live: Authorize and the lock-feed
	 * expansion both classify through here.
	 */
	GroupMembership classify(Snapshot snapshot, boolean machine, Instant now) {
		boolean restrictUnknown = properties.getStalePolicy() == GroupSnapshotProperties.StalePolicy.DENY;
		if (snapshot == null || snapshot.assertedAt() == null) {
			return machine
					? GroupMembership.none()
					: new GroupMembership(GroupMembership.Status.MISSING, Set.of(), null, null, restrictUnknown);
		}
		Set<String> groups = setOf(snapshot.groups());
		boolean fresh = snapshot.assertedAt().plus(properties.getSnapshotTtl()).isAfter(now);
		return new GroupMembership(fresh ? GroupMembership.Status.FRESH : GroupMembership.Status.STALE, groups,
				snapshot.assertedAt(), snapshot.source(), restrictUnknown);
	}

	/**
	 * Records the groups a validated IdP token asserted for {@code identity}. Never
	 * fails the caller's sign-in: a capture that cannot be written leaves the
	 * previous membership in place, which only ages towards unknown (fail closed).
	 *
	 * @param groups
	 *            the asserted groups, or null when the token carried no groups
	 *            claim at all. A missing claim asserts nothing and changes nothing:
	 *            the requester picks a token's scopes, so treating "no claim" as
	 *            "no groups" would let a user shed a denied group.
	 * @return true when the snapshot row changed
	 */
	public Mono<Boolean> capture(String identity, Collection<String> groups, Instant assertedAt,
			GroupSnapshotSource source, String subject) {
		if (groups == null) {
			return noAssertion(source);
		}
		return write(identity, normalize(groups), assertedAt, source, subject, Duration.ZERO)
				.onErrorResume(failure -> captureFailed(source, failure));
	}

	/**
	 * A REST bearer from the configured IdP. Presented on every API call, so an
	 * assertion this replica has already handled is skipped without a database
	 * round trip, and unchanged groups refresh the row at most hourly. A null
	 * {@code groups} (no claim) asserts nothing, as for {@link #capture}.
	 */
	public Mono<Boolean> observeBearer(String identity, Collection<String> groups, Instant issuedAt, String subject) {
		if (groups == null) {
			return noAssertion(GroupSnapshotSource.REST_BEARER);
		}
		if (identity == null || identity.isBlank() || issuedAt == null) {
			// No iat: the assertion's age is unknowable, so it cannot vouch for freshness.
			return Mono.just(false);
		}
		Set<String> normalized = normalize(groups);
		Duration granularity = bearerGranularity();
		synchronized (bearerSeen) {
			BearerSeen seen = bearerSeen.get(identity);
			if (seen != null && seen.groups().equals(normalized)
					&& !issuedAt.isAfter(seen.assertedAt().plus(granularity))) {
				return Mono.just(false);
			}
		}
		return write(identity, normalized, issuedAt, GroupSnapshotSource.REST_BEARER, subject, granularity)
				.doOnNext(ignored -> {
					// Only a completed write marks the assertion handled; a failed one is
					// retried on the next request that carries it.
					synchronized (bearerSeen) {
						BearerSeen seen = bearerSeen.get(identity);
						if (seen == null || seen.assertedAt().isBefore(issuedAt)) {
							bearerSeen.put(identity, new BearerSeen(issuedAt, normalized));
						}
					}
				}).onErrorResume(failure -> captureFailed(GroupSnapshotSource.REST_BEARER, failure));
	}

	private static Mono<Boolean> noAssertion(GroupSnapshotSource source) {
		LOG.debug("a {} token carried no groups claim; the stored group snapshot is left as it was", source.value());
		return Mono.just(false);
	}

	private static Mono<Boolean> captureFailed(GroupSnapshotSource source, Throwable failure) {
		LOG.warn("group snapshot capture from a {} token failed; the previous membership stands: {}", source.value(),
				failure.toString());
		return Mono.just(false);
	}

	private Duration bearerGranularity() {
		Duration quarterTtl = properties.getSnapshotTtl().dividedBy(4);
		return quarterTtl.compareTo(BEARER_REFRESH_GRANULARITY) < 0 ? quarterTtl : BEARER_REFRESH_GRANULARITY;
	}

	// Errors propagate to the public entry points, which decide what a failure
	// means for their caller.
	private Mono<Boolean> write(String identity, Set<String> groups, Instant assertedAt, GroupSnapshotSource source,
			String subject, Duration refreshGranularity) {
		if (identity == null || identity.isBlank()) {
			return Mono.just(false);
		}
		Instant now = Instant.now();
		// An assertion cannot postdate its capture: a future iat (IdP clock skew)
		// would otherwise stretch freshness past the TTL.
		Instant asserted = assertedAt == null || assertedAt.isAfter(now) ? now : assertedAt;
		String[] sorted = groups.toArray(String[]::new);
		DatabaseClient.GenericExecuteSpec statement = db.sql(CAPTURE).bind("identity", identity).bind("groups", sorted)
				.bind("assertedAt", asserted).bind("capturedAt", now).bind("source", source.value())
				.bind("refreshBefore", asserted.minus(refreshGranularity));
		statement = subject == null || subject.isBlank()
				? statement.bindNull("subject", String.class)
				: statement.bind("subject", subject);
		Mono<Boolean> written = statement
				.map((row, meta) -> new CaptureResult(row.get("written", Long.class),
						row.get("previous", String[].class), Boolean.TRUE.equals(row.get("existed", Boolean.class))))
				.one().flatMap(result -> {
					if (result.written() == null || result.written() == 0) {
						return Mono.just(false);
					}
					return audit.record(captureAudit(identity, groups, asserted, now, source, result)).thenReturn(true);
				});
		return tx.transactional(written)
				.flatMap(changed -> changed ? republishGroupLocks().thenReturn(true) : Mono.just(false));
	}

	private record CaptureResult(Long written, String[] previous, boolean existed) {
	}

	private AuditRecord captureAudit(String identity, Set<String> groups, Instant asserted, Instant now,
			GroupSnapshotSource source, CaptureResult result) {
		Map<String, String> detail = new HashMap<>();
		detail.put("source", source.value());
		detail.put("group_count", Integer.toString(groups.size()));
		detail.put("groups", auditGroups(groups));
		detail.put("asserted_at", asserted.toString());
		String change;
		if (!result.existed()) {
			change = "created";
		} else if (Objects.equals(setOf(result.previous()), groups)) {
			change = "refreshed";
		} else {
			change = "changed";
		}
		detail.put("change", change);
		if (!asserted.plus(properties.getSnapshotTtl()).isAfter(now)) {
			// An old but still unexpired token: captured, yet already stale.
			detail.put("stale_on_capture", "true");
		}
		return AuditRecord.builder(identity, identity, CAPTURE_ACTION, "success").detail(detail).build();
	}

	// A capture can move an identity into or out of a locked group. Re-send every
	// live group lock on this replica's feed so the per-stream expansion recomputes
	// who it names now; other replicas recompute at their next lock-feed resync.
	private Mono<Void> republishGroupLocks() {
		Instant now = Instant.now();
		return accessLocks.findAll().filter(lock -> lock.expiresAt() == null || lock.expiresAt().isAfter(now))
				.filter(lock -> targetsGroups(lock.targetSelector())).doOnNext(lockFeedHub::publishAdded).then()
				.onErrorResume(failure -> {
					LOG.warn("re-sending group locks after a snapshot capture failed: {}", failure.toString());
					return Mono.empty();
				});
	}

	static boolean targetsGroups(JsonNode selector) {
		if (selector == null || !selector.isObject()) {
			return false;
		}
		JsonNode one = selector.get("group");
		if (one != null && one.isString()) {
			return true;
		}
		JsonNode many = selector.get("groups");
		if (many != null && many.isArray()) {
			for (JsonNode element : many) {
				if (element.isString()) {
					return true;
				}
			}
		}
		return false;
	}

	static Set<String> normalize(Collection<String> groups) {
		Set<String> out = new TreeSet<>();
		if (groups != null) {
			for (String group : groups) {
				if (group != null && !group.isBlank()) {
					out.add(group);
				}
			}
		}
		return out;
	}

	private static String auditGroups(Set<String> groups) {
		String joined = String.join(",", groups);
		if (joined.length() <= AUDIT_GROUPS_MAX_CHARS) {
			return joined;
		}
		return joined.substring(0, AUDIT_GROUPS_MAX_CHARS) + "...";
	}

	private static Instant instant(OffsetDateTime value) {
		return value == null ? null : value.toInstant();
	}

	static Set<String> setOf(String[] groups) {
		return groups == null ? Set.of() : Set.copyOf(Arrays.asList(groups));
	}
}
