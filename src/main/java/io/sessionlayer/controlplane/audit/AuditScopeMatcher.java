package io.sessionlayer.controlplane.audit;

import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.platform.PlatformScope;
import io.sessionlayer.controlplane.platform.PlatformScopes;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.databind.JsonNode;

public final class AuditScopeMatcher {

	private AuditScopeMatcher() {
	}

	public static boolean inScope(AuditEvent event, List<JsonNode> scopes) {
		Map<String, String> labels = labels(event.nodeLabels());
		Instant at = event.occurredAt();
		for (JsonNode scope : scopes) {
			if (coversUser(scope, labels, at, event.actor()) || coversUser(scope, labels, at, event.subject())) {
				return true;
			}
		}
		return false;
	}

	// A users facet matches if EITHER actor or subject is in the set, as the SQL
	// predicate does; the label and time facets are the same for both.
	private static boolean coversUser(JsonNode scope, Map<String, String> labels, Instant at, String user) {
		try {
			return PlatformScopes.covers(scope, new PlatformScope(labels, user, at));
		} catch (RuntimeException failClosed) {
			return false;
		}
	}

	private static Map<String, String> labels(JsonNode node) {
		if (node == null || !node.isObject()) {
			return Map.of();
		}
		Map<String, String> map = new HashMap<>();
		for (var property : node.properties()) {
			if (property.getValue() != null && property.getValue().isString()) {
				map.put(property.getKey(), property.getValue().stringValue());
			}
		}
		return map;
	}
}
