package io.sessionlayer.controlplane.web;

import io.sessionlayer.controlplane.api.GroupSnapshotsApi;
import io.sessionlayer.controlplane.api.model.GroupSnapshotPage;
import io.sessionlayer.controlplane.api.model.GroupSnapshotResource;
import io.sessionlayer.controlplane.api.model.GroupSnapshotSource;
import io.sessionlayer.controlplane.api.model.GroupSnapshotState;
import io.sessionlayer.controlplane.groups.GroupSnapshotService;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import java.time.Instant;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * The IdP group snapshots SSH authorization matches group selectors against,
 * read-only. Gated by {@code rbac:read}: who is in which group is the same kind
 * of fact as who holds which platform role.
 */
@RestController
public class GroupSnapshotController implements GroupSnapshotsApi {

	private final GroupSnapshotService snapshots;
	private final PlatformAccess access;

	public GroupSnapshotController(GroupSnapshotService snapshots, PlatformAccess access) {
		this.snapshots = snapshots;
		this.access = access;
	}

	@Override
	public Mono<ResponseEntity<GroupSnapshotPage>> listGroupSnapshots(String cursor, Integer limit, String identity,
			GroupSnapshotState state, ServerWebExchange exchange) {
		Boolean fresh = state == null ? null : state == GroupSnapshotState.FRESH;
		return access.withPermission(PlatformPermissions.RBAC_READ, subject -> snapshots
				.list(cursor, limit, identity, fresh, Instant.now())
				.map(page -> ResponseEntity.ok(
						new GroupSnapshotPage(page.items().stream().map(GroupSnapshotController::toResource).toList())
								.nextCursor(page.nextCursor()))));
	}

	private static GroupSnapshotResource toResource(GroupSnapshotService.Listed snapshot) {
		return new GroupSnapshotResource(snapshot.identity(), snapshot.groups(),
				ApiConversions.toOffset(snapshot.assertedAt()), ApiConversions.toOffset(snapshot.capturedAt()),
				GroupSnapshotSource.fromValue(snapshot.source()),
				snapshot.fresh() ? GroupSnapshotState.FRESH : GroupSnapshotState.STALE,
				ApiConversions.toOffset(snapshot.staleAt()));
	}
}
