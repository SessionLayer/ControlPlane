package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.sessionlayer.controlplane.authz.GroupMembership;
import io.sessionlayer.controlplane.authz.Identities;
import io.sessionlayer.controlplane.groups.GroupSnapshotService;
import io.sessionlayer.controlplane.groups.GroupSnapshotSource;
import io.sessionlayer.controlplane.oidc.GroupsClaim;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.support.AbstractConfigApiIT;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.test.web.reactive.server.WebTestClient;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

class GroupSnapshotListIT extends AbstractConfigApiIT {

	// The default snapshot-ttl; this context does not override it.
	private static final Duration TTL = Duration.ofHours(12);

	@Autowired
	private GroupSnapshotService snapshots;
	@Autowired
	private DatabaseClient db;
	@Autowired
	private ObjectMapper objectMapper;

	private final List<String> seeded = new ArrayList<>();

	@AfterEach
	void cleanUp() {
		seeded.forEach(identity -> db.sql("DELETE FROM runtime.identity_group_snapshot WHERE identity = :identity")
				.bind("identity", identity).then().block());
		seeded.clear();
	}

	@Test
	void readIsGatedByRbacRead() {
		String none = tokenWith("svc-gs-none-" + UUID.randomUUID());
		list(none, "").expectStatus().isForbidden();
		String auditor = tokenWith("svc-gs-audit-" + UUID.randomUUID(), PlatformPermissions.AUDIT_READ,
				PlatformPermissions.LOCK_READ);
		list(auditor, "").expectStatus().isForbidden();
		String reader = tokenWith("svc-gs-rbac-" + UUID.randomUUID(), PlatformPermissions.RBAC_READ);
		list(reader, "").expectStatus().isOk();
	}

	@Test
	void anEntryShowsTheAssertionSortedAndWhenItGoesStale() {
		String identity = "gs-fresh-" + suffix() + "@corp.example";
		Instant assertedAt = Instant.now().minus(Duration.ofHours(1)).truncatedTo(ChronoUnit.SECONDS);
		capture(identity, List.of("sre", "Domain Admins", "oncall", "sre"), assertedAt,
				GroupSnapshotSource.DEVICE_FLOW);

		JsonNode entry = only(reader(), identity);
		assertThat(entry.get("identity").asString()).isEqualTo(identity);
		assertThat(strings(entry.get("groups"))).containsExactly("Domain Admins", "oncall", "sre");
		assertThat(instant(entry, "assertedAt")).isEqualTo(assertedAt);
		assertThat(instant(entry, "capturedAt")).isAfterOrEqualTo(assertedAt);
		assertThat(entry.get("source").asString()).isEqualTo("device_flow");
		assertThat(entry.get("state").asString()).isEqualTo("fresh");
		assertThat(instant(entry, "staleAt")).isEqualTo(assertedAt.plus(TTL));
	}

	@Test
	void anAssertionOlderThanTheTtlIsStale() {
		String identity = "gs-old-" + suffix() + "@corp.example";
		Instant assertedAt = Instant.now().minus(TTL).minus(Duration.ofMinutes(5)).truncatedTo(ChronoUnit.SECONDS);
		capture(identity, List.of("sre"), assertedAt, GroupSnapshotSource.REST_BEARER);

		JsonNode entry = only(reader(), identity);
		assertThat(entry.get("state").asString()).isEqualTo("stale");
		assertThat(entry.get("source").asString()).isEqualTo("rest_bearer");
		assertThat(instant(entry, "staleAt")).isEqualTo(assertedAt.plus(TTL));
		assertThat(snapshots.membership(identity, Instant.now()).block().status())
				.isEqualTo(GroupMembership.Status.STALE);
	}

	@Test
	void anInvalidatedEntryIsStaleFromItsInvalidation() {
		String identity = "gs-invalid-" + suffix() + "@corp.example";
		Instant assertedAt = Instant.now().minus(Duration.ofMinutes(10)).truncatedTo(ChronoUnit.SECONDS);
		capture(identity, List.of("sre"), assertedAt, GroupSnapshotSource.DEVICE_FLOW);
		assertThat(snapshots.capture(identity, GroupsClaim.malformed(), Instant.now(), GroupSnapshotSource.REST_BEARER,
				"sub-" + identity).block()).isFalse();
		Instant invalidatedAt = db
				.sql("SELECT invalidated_at FROM runtime.identity_group_snapshot WHERE identity = :identity")
				.bind("identity", identity).map(row -> row.get("invalidated_at", OffsetDateTime.class)).one().block()
				.toInstant();

		JsonNode entry = only(reader(), identity);
		// The assertion is young, but authorization treats it as unknown: so must
		// the operator's view, including when it went stale.
		assertThat(entry.get("state").asString()).isEqualTo("stale");
		assertThat(instant(entry, "staleAt")).isEqualTo(invalidatedAt).isBefore(assertedAt.plus(TTL));
		assertThat(strings(entry.get("groups"))).containsExactly("sre");
		assertThat(snapshots.membership(identity, Instant.now()).block().status())
				.isEqualTo(GroupMembership.Status.STALE);
	}

	@Test
	void theStateFilterSelectsWhatAuthorizationTreatsAsFreshOrStale() {
		String fresh = "gs-sf-fresh-" + suffix();
		String stale = "gs-sf-stale-" + suffix();
		String invalidated = "gs-sf-invalid-" + suffix();
		capture(fresh, List.of("a"), Instant.now().minusSeconds(60), GroupSnapshotSource.DEVICE_FLOW);
		capture(stale, List.of("a"), Instant.now().minus(TTL).minusSeconds(60), GroupSnapshotSource.DEVICE_FLOW);
		capture(invalidated, List.of("a"), Instant.now().minusSeconds(60), GroupSnapshotSource.DEVICE_FLOW);
		snapshots.capture(invalidated, GroupsClaim.malformed(), Instant.now(), GroupSnapshotSource.DEVICE_FLOW,
				"sub-" + invalidated).block();

		String reader = reader();
		assertThat(identities(reader, "?identity=" + fresh + "&state=fresh")).containsExactly(fresh);
		assertThat(identities(reader, "?identity=" + fresh + "&state=stale")).isEmpty();
		assertThat(identities(reader, "?identity=" + stale + "&state=fresh")).isEmpty();
		assertThat(identities(reader, "?identity=" + stale + "&state=stale")).containsExactly(stale);
		assertThat(identities(reader, "?identity=" + invalidated + "&state=fresh")).isEmpty();
		assertThat(identities(reader, "?identity=" + invalidated + "&state=stale")).containsExactly(invalidated);
	}

	@Test
	void theFilterAndTheReportedStateAgreeAtTheTtlBoundary() {
		String identity = "gs-edge-" + suffix();
		Instant assertedAt = Instant.now().minusSeconds(60).truncatedTo(ChronoUnit.SECONDS);
		capture(identity, List.of("a"), assertedAt, GroupSnapshotSource.DEVICE_FLOW);
		Instant expiry = assertedAt.plus(TTL);

		// One microsecond before the expiry the entry is fresh; at it, stale.
		// The SQL filter and the state the entry reports must agree on both
		// sides, and with the membership authorization computes.
		for (Instant now : List.of(expiry.minus(1, ChronoUnit.MICROS), expiry)) {
			boolean fresh = now.isBefore(expiry);
			assertThat(snapshots.membership(identity, now).block().status())
					.isEqualTo(fresh ? GroupMembership.Status.FRESH : GroupMembership.Status.STALE);
			List<GroupSnapshotService.Listed> all = snapshots.list(null, null, identity, null, now).block().items();
			assertThat(all).singleElement().satisfies(entry -> assertThat(entry.fresh()).isEqualTo(fresh));
			assertThat(snapshots.list(null, null, identity, true, now).block().items()).hasSize(fresh ? 1 : 0);
			assertThat(snapshots.list(null, null, identity, false, now).block().items()).hasSize(fresh ? 0 : 1);
		}
	}

	@Test
	void pagesWalkEveryEntryOnceInIdentityOrder() {
		String prefix = "gs-page-" + suffix() + "-";
		List<String> mine = List.of(prefix + "a", prefix + "b", prefix + "c", prefix + "d", prefix + "e");
		for (String identity : mine.reversed()) {
			capture(identity, List.of("g"), Instant.now().minusSeconds(60), GroupSnapshotSource.DEVICE_FLOW);
		}

		String reader = reader();
		List<String> walked = new ArrayList<>();
		String cursor = null;
		for (int pages = 0; pages < 10_000; pages++) {
			JsonNode page = page(reader, "?limit=2" + (cursor == null ? "" : "&cursor=" + cursor));
			assertThat(page.get("items").size()).isLessThanOrEqualTo(2);
			page.get("items").forEach(item -> walked.add(item.get("identity").asString()));
			JsonNode next = page.get("nextCursor");
			if (next == null || next.isNull()) {
				break;
			}
			cursor = next.asString();
		}
		assertThat(walked).doesNotHaveDuplicates();
		assertThat(walked.stream().filter(identity -> identity.startsWith(prefix)).toList())
				.containsExactlyElementsOf(mine);
		assertThat(walked).isEqualTo(inDatabaseOrder(walked));
	}

	@Test
	void theCursorCarriesTheLongestIdentityItsBoundAllows() {
		// The contract bounds a cursor at 512 characters, so base64url carries an
		// identity of up to 384 UTF-8 bytes: more than a conformant OIDC sub (255
		// ASCII characters) or email address (254 octets) can be.
		String prefix = "gs-long-" + suffix() + "-";
		String suffix = "@corp.example";
		int filler = (384 - prefix.length() - suffix.length()) / 2;
		String longest = prefix + "\u00e9".repeat(filler) + "e".repeat((384 - prefix.length() - suffix.length()) % 2)
				+ suffix;
		assertThat(longest.getBytes(StandardCharsets.UTF_8)).hasSize(384);
		// A proper prefix sorts first in every collation, so the next entry is this
		// one.
		String next = longest + "x";
		capture(longest, List.of("g"), Instant.now().minusSeconds(60), GroupSnapshotSource.DEVICE_FLOW);
		capture(next, List.of("g"), Instant.now().minusSeconds(60), GroupSnapshotSource.DEVICE_FLOW);

		String reader = reader();
		JsonNode first = page(reader, "?limit=1&cursor=" + CursorPages.encodeKeyCursor(prefix));
		assertThat(first.get("items").get(0).get("identity").asString()).isEqualTo(longest);
		String cursor = first.get("nextCursor").asString();
		assertThat(cursor).hasSize(512);
		JsonNode second = page(reader, "?limit=1&cursor=" + cursor);
		assertThat(second.get("items").get(0).get("identity").asString()).isEqualTo(next);
	}

	@Test
	void theIdentityFilterFindsTheStoredSpellingOfWhatWasTyped() {
		// Email identities are stored folded (this context's identity claim is
		// email), so an operator typing the address as the person writes it must
		// still find the entry, as the session and lease filters do.
		String id = suffix();
		String stored = "gs-case-" + id + "@corp.example";
		capture(stored, List.of("sre"), Instant.now().minusSeconds(60), GroupSnapshotSource.DEVICE_FLOW);

		String reader = reader();
		assertThat(identities(reader, "?identity=GS-Case-" + id.toUpperCase(Locale.ROOT) + "@Corp.Example"))
				.containsExactly(stored);
		assertThat(identities(reader, "?identity=" + stored)).containsExactly(stored);
		assertThat(identities(reader, "?identity=gs-case-" + id + "@corp.example.org")).isEmpty();
	}

	@Test
	void anIdentityWithoutASnapshotIsAnEmptyPage() {
		String reader = reader();
		assertThat(identities(reader, "?identity=gs-nobody-" + suffix())).isEmpty();
		// A service account's membership is known to be empty, and it has no entry.
		String machine = "svc-gs-machine-" + UUID.randomUUID();
		tokenWith(machine);
		String principal = Identities.serviceAccount(machine);
		assertThat(snapshots.membership(principal, Instant.now()).block().status())
				.isEqualTo(GroupMembership.Status.NONE);
		assertThat(identities(reader, "?identity=" + principal)).isEmpty();
	}

	@Test
	void malformedInputIsAProblemNotAServerError() {
		String reader = reader();
		String invalidUtf8 = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[]{(byte) 0xC3, 0x28});
		String nul = Base64.getUrlEncoder().withoutPadding().encodeToString("gs\0x".getBytes(StandardCharsets.UTF_8));
		for (String query : List.of("?cursor=not-a-cursor", "?cursor=" + invalidUtf8, "?cursor=" + nul,
				"?state=expired", "?limit=0", "?limit=201",
				// A well-formed cursor, one character over the contract's bound.
				"?cursor=" + CursorPages.encodeKeyCursor("a".repeat(385)))) {
			list(reader, query).expectStatus().isBadRequest().expectHeader()
					.contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON);
		}
		// Refused by the contract's bound before the controller runs; the detail
		// names the parameter and never echoes the value.
		String overlong = "gs-overlong-" + "x".repeat(501);
		list(reader, "?identity=" + overlong).expectStatus().isBadRequest().expectHeader()
				.contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON).expectBody().jsonPath("$.detail")
				.value(detail -> assertThat((String) detail).startsWith("identity: ").doesNotContain(overlong));
		// Through the builder, so the NUL reaches the server as %00.
		client.get().uri(builder -> builder.path("/v1/group-snapshots").queryParam("identity", "gs\0x").build())
				.header("Authorization", "Bearer " + reader).exchange().expectStatus().isBadRequest().expectHeader()
				.contentTypeCompatibleWith(MediaType.APPLICATION_PROBLEM_JSON);
		assertThatThrownBy(() -> CursorPages.decodeKeyCursor(nul)).isInstanceOf(ApiProblemException.class);
	}

	private void capture(String identity, List<String> groups, Instant assertedAt, GroupSnapshotSource source) {
		seeded.add(identity);
		assertThat(snapshots.capture(identity, GroupsClaim.asserted(groups), assertedAt, source, "sub-" + identity)
				.block()).isTrue();
	}

	private String reader() {
		return tokenWith("svc-gs-reader-" + UUID.randomUUID(), PlatformPermissions.RBAC_READ);
	}

	private WebTestClient.ResponseSpec list(String token, String query) {
		return client.get().uri("/v1/group-snapshots" + query).header("Authorization", "Bearer " + token).exchange();
	}

	private JsonNode page(String token, String query) {
		byte[] raw = list(token, query).expectStatus().isOk().expectBody().returnResult().getResponseBody();
		return objectMapper.readTree(raw);
	}

	private List<String> identities(String token, String query) {
		List<String> out = new ArrayList<>();
		page(token, query).get("items").forEach(item -> out.add(item.get("identity").asString()));
		return out;
	}

	private JsonNode only(String token, String identity) {
		JsonNode items = page(token, "?identity=" + identity).get("items");
		assertThat(items.size()).isEqualTo(1);
		return items.get(0);
	}

	// The order the database's collation gives, which is the order the cursor
	// pages in; Java's String order may differ.
	private List<String> inDatabaseOrder(List<String> identities) {
		return db.sql("SELECT identity FROM unnest(:identities::text[]) AS t(identity) ORDER BY identity")
				.bind("identities", identities.toArray(String[]::new)).map(row -> row.get("identity", String.class))
				.all().collectList().block();
	}

	private static Instant instant(JsonNode entry, String field) {
		return OffsetDateTime.parse(entry.get(field).asString()).toInstant();
	}

	private static List<String> strings(JsonNode array) {
		List<String> out = new ArrayList<>();
		array.forEach(element -> out.add(element.asString()));
		return out;
	}

	private static String suffix() {
		return UUID.randomUUID().toString().substring(0, 8);
	}
}
