package io.sessionlayer.controlplane.groups;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.authz.GroupMembership;
import io.sessionlayer.controlplane.authz.GroupMembershipSource;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.authz.Identities;
import io.sessionlayer.controlplane.data.config.ServiceAccountRepository;
import io.sessionlayer.controlplane.data.runtime.AccessLockRepository;
import io.sessionlayer.controlplane.grpc.LockFeedHub;
import io.sessionlayer.controlplane.oidc.GroupsClaim;
import io.sessionlayer.controlplane.web.ApiProblemException;
import io.sessionlayer.controlplane.web.CursorPages;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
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
 * the groups, when the IdP asserted them (the token's {@code iat}), the IdP
 * subject, and where it was captured. Captures are monotonic: an assertion
 * older than the stored one never replaces it, so replaying an old token cannot
 * roll membership back. Every capture that changes the row is audited
 * ({@code groups.snapshot.capture}) in the same transaction as the write.
 *
 * <p>
 * A sign-in that cannot be captured never leaves the previous snapshot vouching
 * for the identity: a malformed groups claim, a storage failure, or a token
 * from a different IdP subject while the snapshot is fresh (a token with no
 * {@code sub} counts as a different subject) invalidates the snapshot, so
 * membership becomes unknown, and is audited as a failure. A token with no
 * groups claim at all asserts nothing and changes nothing: the requester chose
 * its scopes.
 *
 * <p>
 * Freshness is the assertion's age against {@code snapshot-ttl}; an invalidated
 * snapshot is stale. Service-account principals ({@code sa:<name>}) have no IdP
 * groups by definition ({@link GroupMembership.Status#NONE}); any other
 * identity without a snapshot has unknown membership
 * ({@link GroupMembership.Status#MISSING}).
 */
@Service
public class GroupSnapshotService implements GroupMembershipSource {

	static final String CAPTURE_ACTION = "groups.snapshot.capture";
	static final String NO_CLAIM_METRIC = "sessionlayer.groups.snapshot.no_claim";
	static final String CAPTURE_FAILED_METRIC = "sessionlayer.groups.snapshot.capture_failed";

	static final String REASON_MALFORMED_CLAIM = "groups_claim_malformed";
	static final String REASON_SUBJECT_MISMATCH = "subject_mismatch";
	static final String REASON_CAPTURE_ERROR = "capture_error";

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
			SELECT groups, asserted_at, source, invalidated_at FROM runtime.identity_group_snapshot
			WHERE identity = :identity""";

	// prev and the upsert see the same statement snapshot, so prev is the row
	// as it was before this capture. The WHERE keeps captures monotonic in
	// asserted_at, refuses a different IdP subject while the stored assertion
	// is fresh, and skips a rewrite that would change nothing but a recent
	// timestamp. (xmax = 0) is true only for a freshly inserted row.
	private static final String CAPTURE = """
			WITH prev AS (
			    SELECT groups, subject, asserted_at FROM runtime.identity_group_snapshot WHERE identity = :identity
			), upsert AS (
			    INSERT INTO runtime.identity_group_snapshot AS s
			        (identity, groups, asserted_at, captured_at, source, subject)
			    VALUES (:identity, :groups, :assertedAt, :capturedAt, :source, :subject)
			    ON CONFLICT (identity) DO UPDATE SET groups = EXCLUDED.groups, asserted_at = EXCLUDED.asserted_at,
			        captured_at = EXCLUDED.captured_at, source = EXCLUDED.source, subject = EXCLUDED.subject,
			        invalidated_at = NULL, invalid_reason = NULL, version = s.version + 1,
			        updated_at = EXCLUDED.captured_at
			    WHERE s.asserted_at < EXCLUDED.asserted_at
			        AND (s.subject = EXCLUDED.subject OR s.asserted_at <= :staleBefore)
			        AND (s.groups IS DISTINCT FROM EXCLUDED.groups OR s.asserted_at <= :refreshBefore
			            OR s.invalidated_at IS NOT NULL OR s.subject IS DISTINCT FROM EXCLUDED.subject)
			    RETURNING (xmax = 0) AS inserted
			)
			SELECT (SELECT count(*) FROM upsert) AS written, (SELECT bool_or(inserted) FROM upsert) AS inserted,
			    (SELECT groups FROM prev) AS previous, (SELECT subject FROM prev) AS previous_subject,
			    (SELECT asserted_at FROM prev) AS previous_asserted_at""";

	private static final String LIST_COLUMNS = "identity, groups, asserted_at, captured_at, source, invalidated_at";

	// The freshness rule of classify, as SQL over the same columns.
	private static final String FRESH_ONLY = "invalidated_at IS NULL AND asserted_at > :staleBefore";
	private static final String STALE_ONLY = "(invalidated_at IS NOT NULL OR asserted_at <= :staleBefore)";

	private static final String INVALIDATE = """
			UPDATE runtime.identity_group_snapshot
			SET invalidated_at = :now, invalid_reason = :reason, version = version + 1, updated_at = :now
			WHERE identity = :identity""";

	private final DatabaseClient db;
	private final TransactionalOperator tx;
	private final AuditEventStore audit;
	private final ServiceAccountRepository serviceAccounts;
	private final AccessLockRepository accessLocks;
	private final LockFeedHub lockFeedHub;
	private final IdentityMatching identities;
	private final GroupSnapshotProperties properties;
	private final MeterRegistry meters;

	// identity -> the newest bearer assertion this replica has already handled,
	// so a token re-presented on every REST call costs no database write and
	// logs its missing claim once.
	private final Map<String, BearerSeen> bearerSeen = new LinkedHashMap<>(256, 0.75f, true) {
		@Override
		protected boolean removeEldestEntry(Map.Entry<String, BearerSeen> eldest) {
			return size() > BEARER_CACHE_SIZE;
		}
	};

	private record BearerSeen(Instant assertedAt, GroupsClaim claim) {
	}

	public GroupSnapshotService(DatabaseClient db, TransactionalOperator tx, AuditEventStore audit,
			ServiceAccountRepository serviceAccounts, AccessLockRepository accessLocks, LockFeedHub lockFeedHub,
			GroupSnapshotProperties properties, MeterRegistry meters, IdentityMatching identities) {
		this.db = db;
		this.tx = tx;
		this.audit = audit;
		this.serviceAccounts = serviceAccounts;
		this.accessLocks = accessLocks;
		this.lockFeedHub = lockFeedHub;
		this.properties = properties;
		this.meters = meters;
		this.identities = identities;
	}

	@Override
	public Mono<GroupMembership> membership(String identity, Instant now) {
		if (identity == null || identity.isBlank()) {
			return Mono.just(classify(null, false, now));
		}
		return db.sql(SELECT_SNAPSHOT).bind("identity", identity)
				.map((row, meta) -> new Snapshot(row.get("groups", String[].class),
						instant(row.get("asserted_at", OffsetDateTime.class)), row.get("source", String.class),
						row.get("invalidated_at", OffsetDateTime.class) != null))
				.one().map(snapshot -> classify(snapshot, false, now)).switchIfEmpty(
						Mono.defer(() -> isServiceAccount(identity).map(machine -> classify(null, machine, now))));
	}

	/**
	 * Only the service-account namespace names a machine. A person's identity is
	 * never taken for one, so an account named after someone cannot turn their
	 * unknown membership into a known-empty one and lift a deny, lock or limit that
	 * unknown membership triggers.
	 */
	private Mono<Boolean> isServiceAccount(String identity) {
		if (!identity.startsWith(Identities.SERVICE_ACCOUNT_PREFIX)) {
			return Mono.just(false);
		}
		return serviceAccounts.findByName(identity.substring(Identities.SERVICE_ACCOUNT_PREFIX.length())).hasElement();
	}

	/** A stored snapshot row, as the lock-feed expansion also reads it. */
	record Snapshot(String[] groups, Instant assertedAt, String source, boolean invalidated) {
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
		boolean fresh = fresh(snapshot.assertedAt(), snapshot.invalidated(), now);
		return new GroupMembership(fresh ? GroupMembership.Status.FRESH : GroupMembership.Status.STALE, groups,
				snapshot.assertedAt(), snapshot.source(), restrictUnknown);
	}

	private boolean fresh(Instant assertedAt, boolean invalidated, Instant now) {
		return !invalidated && assertedAt.plus(properties.getSnapshotTtl()).isAfter(now);
	}

	/**
	 * One identity's snapshot as the operator listing shows it, judged at one
	 * instant. {@code staleAt} is when the entry became or becomes stale: the
	 * assertion plus the TTL, or the invalidation when that came first.
	 */
	public record Listed(String identity, List<String> groups, Instant assertedAt, Instant capturedAt, String source,
			boolean fresh, Instant staleAt) {
	}

	/**
	 * The operator listing ({@code GET /v1/group-snapshots}), ordered by identity.
	 * {@code fresh} keeps only fresh (true) or only stale (false) entries, by the
	 * rule {@link #classify} applies; null keeps both.
	 */
	public Mono<CursorPages.Page<Listed>> list(String cursor, Integer limit, String identity, Boolean fresh,
			Instant now) {
		int pageSize = CursorPages.clamp(limit);
		String after = CursorPages.decodeKeyCursor(cursor);
		boolean byIdentity = identity != null && !identity.isEmpty();
		if (byIdentity && identity.indexOf('\0') >= 0) {
			// PostgreSQL text cannot hold a NUL, so binding one is a server error.
			return Mono.error(ApiProblemException.malformed("identity must not contain NUL"));
		}
		// Microseconds, as PostgreSQL stores them, so the filter and the state each
		// entry reports judge the same instant.
		Instant at = now.truncatedTo(ChronoUnit.MICROS);
		List<String> where = new ArrayList<>();
		if (after != null) {
			where.add("identity > :after");
		}
		if (byIdentity) {
			// The spelling typed and the stored canonical one, as the session and lease
			// filters match.
			where.add("identity = ANY(:identities)");
		}
		if (fresh != null) {
			where.add(fresh ? FRESH_ONLY : STALE_ONLY);
		}
		String sql = "SELECT " + LIST_COLUMNS + " FROM runtime.identity_group_snapshot"
				+ (where.isEmpty() ? "" : " WHERE " + String.join(" AND ", where)) + " ORDER BY identity ASC LIMIT "
				+ (pageSize + 1);
		DatabaseClient.GenericExecuteSpec spec = db.sql(sql);
		if (after != null) {
			spec = spec.bind("after", after);
		}
		if (byIdentity) {
			spec = spec.bind("identities", identities.spellings(identity).toArray(String[]::new));
		}
		if (fresh != null) {
			spec = spec.bind("staleBefore", at.minus(properties.getSnapshotTtl()));
		}
		return spec.map((row, meta) -> listed(row.get("identity", String.class), row.get("groups", String[].class),
				instant(row.get("asserted_at", OffsetDateTime.class)),
				instant(row.get("captured_at", OffsetDateTime.class)), row.get("source", String.class),
				instant(row.get("invalidated_at", OffsetDateTime.class)), at)).all().collectList().map(rows -> {
					boolean more = rows.size() > pageSize;
					List<Listed> items = more ? List.copyOf(rows.subList(0, pageSize)) : rows;
					String next = more ? CursorPages.encodeKeyCursor(items.get(items.size() - 1).identity()) : null;
					return new CursorPages.Page<>(items, next);
				});
	}

	private Listed listed(String identity, String[] groups, Instant assertedAt, Instant capturedAt, String source,
			Instant invalidatedAt, Instant at) {
		Instant expiresAt = assertedAt.plus(properties.getSnapshotTtl());
		Instant staleAt = invalidatedAt != null && invalidatedAt.isBefore(expiresAt) ? invalidatedAt : expiresAt;
		return new Listed(identity, List.copyOf(normalize(setOf(groups))), assertedAt, capturedAt, source,
				fresh(assertedAt, invalidatedAt != null, at), staleAt);
	}

	/**
	 * Records what a validated IdP token asserted about {@code identity}'s groups.
	 * Never fails the caller's sign-in: a capture that cannot be written
	 * invalidates the previous snapshot instead, so membership is unknown (fail
	 * closed), and is audited.
	 *
	 * @return true when the snapshot now holds this token's groups
	 */
	public Mono<Boolean> capture(String identity, GroupsClaim claim, Instant assertedAt, GroupSnapshotSource source,
			String subject) {
		return switch (claim.state()) {
			case ABSENT -> noClaim(source);
			case MALFORMED -> invalidate(identity, source, REASON_MALFORMED_CLAIM, "failure").thenReturn(false);
			case ASSERTED -> write(identity, normalize(claim.groups()), assertedAt, source, subject, Duration.ZERO)
					.onErrorResume(failure -> captureFailed(identity, source, failure));
		};
	}

	/**
	 * A REST bearer from the configured IdP. Presented on every API call, so an
	 * assertion this replica has already handled is skipped without a database
	 * round trip, and unchanged groups refresh the row at most hourly.
	 */
	public Mono<Boolean> observeBearer(String identity, GroupsClaim claim, Instant issuedAt, String subject) {
		if (identity == null || identity.isBlank() || issuedAt == null) {
			// No iat: the assertion's age is unknowable, so it cannot vouch for freshness.
			return Mono.just(false);
		}
		GroupsClaim normalized = claim.state() == GroupsClaim.State.ASSERTED
				? GroupsClaim.asserted(normalize(claim.groups()).stream().toList())
				: claim;
		Duration granularity = bearerGranularity();
		synchronized (bearerSeen) {
			BearerSeen seen = bearerSeen.get(identity);
			if (seen != null && seen.claim().equals(normalized)
					&& !issuedAt.isAfter(seen.assertedAt().plus(granularity))) {
				return Mono.just(false);
			}
		}
		GroupSnapshotSource source = GroupSnapshotSource.REST_BEARER;
		Mono<Boolean> handled = switch (normalized.state()) {
			case ABSENT -> noClaim(source);
			case MALFORMED -> invalidate(identity, source, REASON_MALFORMED_CLAIM, "failure").thenReturn(false);
			case ASSERTED -> write(identity, Set.copyOf(normalized.groups()), issuedAt, source, subject, granularity);
		};
		return handled.doOnNext(ignored -> {
			// Only a completed attempt marks the token handled; a failed write is
			// retried on the next request that carries it.
			synchronized (bearerSeen) {
				BearerSeen seen = bearerSeen.get(identity);
				if (seen == null || seen.assertedAt().isBefore(issuedAt)) {
					bearerSeen.put(identity, new BearerSeen(issuedAt, normalized));
				}
			}
		}).onErrorResume(failure -> captureFailed(identity, source, failure));
	}

	private Mono<Boolean> noClaim(GroupSnapshotSource source) {
		Counter.builder(NO_CLAIM_METRIC).tag("source", source.value()).register(meters).increment();
		LOG.info("a {} token carried no groups claim, so the identity's group snapshot is unchanged; configure the "
				+ "IdP to include the claim named by sessionlayer.oidc.groups-claim in every token for this client",
				source.value());
		return Mono.just(false);
	}

	private Mono<Boolean> captureFailed(String identity, GroupSnapshotSource source, Throwable failure) {
		LOG.warn("group snapshot capture from a {} token failed ({}); invalidating the stored snapshot", source.value(),
				rootCause(failure));
		return invalidate(identity, source, REASON_CAPTURE_ERROR, "failure").thenReturn(false);
	}

	/**
	 * Marks the identity's snapshot unknown and audits why. Never errors: if even
	 * this write fails the store is unreachable, and Authorize, which reads the
	 * same store, fails closed on its own.
	 */
	private Mono<Void> invalidate(String identity, GroupSnapshotSource source, String reason, String outcome) {
		return invalidate(identity, source, reason, outcome, Map.of());
	}

	private Mono<Void> invalidate(String identity, GroupSnapshotSource source, String reason, String outcome,
			Map<String, String> extraDetail) {
		Counter.builder(CAPTURE_FAILED_METRIC).tag("source", source.value()).tag("reason", reason).register(meters)
				.increment();
		if (identity == null || identity.isBlank()) {
			return Mono.empty();
		}
		Instant now = Instant.now();
		Mono<Long> invalidated = db.sql(INVALIDATE).bind("identity", identity).bind("now", now).bind("reason", reason)
				.fetch().rowsUpdated();
		Mono<Long> recorded = invalidated.flatMap(rows -> {
			Map<String, String> detail = new HashMap<>(extraDetail);
			detail.put("source", source.value());
			detail.put("reason", reason);
			detail.put("snapshot_invalidated", Boolean.toString(rows > 0));
			return audit.record(AuditRecord.builder(identity, identity, CAPTURE_ACTION, outcome).detail(detail).build())
					.thenReturn(rows);
		});
		return tx.transactional(recorded).flatMap(rows -> rows > 0 ? republishGroupLocks() : Mono.<Void>empty())
				.onErrorResume(failure -> {
					LOG.error("could not invalidate the group snapshot after a failed {} capture ({}): {}",
							source.value(), reason, rootCause(failure));
					return Mono.empty();
				});
	}

	private Duration bearerGranularity() {
		Duration quarterTtl = properties.getSnapshotTtl().dividedBy(4);
		return quarterTtl.compareTo(BEARER_REFRESH_GRANULARITY) < 0 ? quarterTtl : BEARER_REFRESH_GRANULARITY;
	}

	// Errors propagate to the public entry points, which turn them into an
	// invalidation.
	private Mono<Boolean> write(String identity, Set<String> groups, Instant assertedAt, GroupSnapshotSource source,
			String subject, Duration refreshGranularity) {
		if (identity == null || identity.isBlank()) {
			return Mono.just(false);
		}
		Instant now = Instant.now();
		// An assertion cannot postdate its capture: a future iat (IdP clock skew)
		// would otherwise stretch freshness past the TTL.
		Instant asserted = assertedAt == null || assertedAt.isAfter(now) ? now : assertedAt;
		Instant staleBefore = now.minus(properties.getSnapshotTtl());
		if (subject == null || subject.isBlank()) {
			// Without a sub the CP cannot tell whose groups these are, so the token
			// counts as another subject: nothing is captured, and the identity's
			// snapshot stops vouching for it (fail closed).
			LOG.warn("a {} token without a 'sub' claim was refused; the identity's group membership is unknown "
					+ "until a token with its subject is captured", source.value());
			return invalidate(identity, source, REASON_SUBJECT_MISMATCH, "denied", Map.of("subject", "missing"))
					.thenReturn(false);
		}
		String[] sorted = groups.stream().sorted().toArray(String[]::new);
		DatabaseClient.GenericExecuteSpec statement = db.sql(CAPTURE).bind("identity", identity).bind("groups", sorted)
				.bind("assertedAt", asserted).bind("capturedAt", now).bind("source", source.value())
				.bind("subject", subject).bind("refreshBefore", asserted.minus(refreshGranularity))
				.bind("staleBefore", staleBefore);
		Mono<CaptureResult> written = statement.map((row, meta) -> new CaptureResult(row.get("written", Long.class),
				Boolean.TRUE.equals(row.get("inserted", Boolean.class)), row.get("previous", String[].class),
				row.get("previous_subject", String.class),
				instant(row.get("previous_asserted_at", OffsetDateTime.class)))).one().flatMap(result -> {
					if (result.written() == null || result.written() == 0) {
						return Mono.just(result);
					}
					return audit.record(captureAudit(identity, groups, asserted, now, source, subject, result))
							.thenReturn(result);
				});
		return tx.transactional(written).flatMap(result -> {
			if (result.written() != null && result.written() > 0) {
				return republishGroupLocks().thenReturn(true);
			}
			if (subjectConflict(result, subject, staleBefore)) {
				// Two IdP subjects resolve to one identity while the stored assertion is
				// fresh: trust neither until one of them is the only one signing in.
				LOG.warn("a {} token for an identity held by a different IdP subject was refused; the identity's "
						+ "group membership is unknown until the stored assertion goes stale", source.value());
				return invalidate(identity, source, REASON_SUBJECT_MISMATCH, "denied").thenReturn(false);
			}
			return Mono.just(false);
		});
	}

	private record CaptureResult(Long written, boolean inserted, String[] previous, String previousSubject,
			Instant previousAssertedAt) {
	}

	private static boolean subjectConflict(CaptureResult result, String subject, Instant staleBefore) {
		return !Objects.equals(result.previousSubject(), subject) && result.previousAssertedAt() != null
				&& result.previousAssertedAt().isAfter(staleBefore);
	}

	private AuditRecord captureAudit(String identity, Set<String> groups, Instant asserted, Instant now,
			GroupSnapshotSource source, String subject, CaptureResult result) {
		Map<String, String> detail = new HashMap<>();
		detail.put("source", source.value());
		detail.put("group_count", Integer.toString(groups.size()));
		detail.put("groups", auditGroups(groups));
		detail.put("asserted_at", asserted.toString());
		String change;
		if (result.inserted()) {
			change = "created";
		} else if (result.previousSubject() != null && subject != null && !result.previousSubject().equals(subject)) {
			change = "subject_changed";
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
					LOG.warn("re-sending group locks after a snapshot change failed: {}", failure.toString());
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
				// A control character (NUL above all) cannot be stored and no operator
				// writes one into a selector, so such a name is dropped rather than
				// failing the whole capture.
				if (group != null && !group.isBlank() && group.codePoints().noneMatch(Character::isISOControl)) {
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

	private static String rootCause(Throwable failure) {
		Throwable cause = failure;
		while (cause.getCause() != null && cause.getCause() != cause) {
			cause = cause.getCause();
		}
		return cause.getClass().getSimpleName() + ": " + cause.getMessage();
	}

	private static Instant instant(OffsetDateTime value) {
		return value == null ? null : value.toInstant();
	}

	static Set<String> setOf(String[] groups) {
		return groups == null ? Set.of() : Set.copyOf(Arrays.asList(groups));
	}
}
