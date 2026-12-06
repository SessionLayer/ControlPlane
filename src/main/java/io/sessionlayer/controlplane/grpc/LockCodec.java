package io.sessionlayer.controlplane.grpc;

import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.data.runtime.AccessLock;
import io.sessionlayer.controlplane.grpc.v1.Lock;
import io.sessionlayer.controlplane.grpc.v1.LockMode;
import io.sessionlayer.controlplane.grpc.v1.LockTarget;
import java.time.Instant;
import java.util.function.Consumer;
import tools.jackson.databind.JsonNode;

final class LockCodec {

	private LockCodec() {
	}

	static Lock toProto(AccessLock lock, IdentityMatching identities) {
		return Lock.newBuilder().setLockId(lock.id().toString()).setTarget(toTarget(lock.targetSelector(), identities))
				.setExpiresAtEpochSeconds(epoch(lock.expiresAt())).setCreatedAtEpochSeconds(epoch(lock.createdAt()))
				.setReason(nullToEmpty(lock.reason())).setMode(mode(lock.mode())).build();
	}

	private static LockMode mode(String mode) {
		return "best_effort".equals(mode) ? LockMode.LOCK_MODE_BEST_EFFORT : LockMode.LOCK_MODE_STRICT;
	}

	/**
	 * The Gateway matches a live session's identity byte for byte against
	 * {@code identities}, and that identity is canonical, so an identity target
	 * goes out canonical however the lock was written.
	 */
	static LockTarget toTarget(JsonNode selector, IdentityMatching identities) {
		LockTarget.Builder target = LockTarget.newBuilder();
		if (selector == null || !selector.isObject()) {
			return target.build();
		}
		Consumer<String> identity = value -> target.addIdentities(identities.canonical(value));
		addAll(selector, "identities", identity);
		addAll(selector, "groups", target::addGroups);
		addAll(selector, "node_ids", target::addNodeIds);
		addAll(selector, "principals", target::addPrincipals);
		addAll(selector, "node_labels", target::addNodeLabels);
		addOne(selector, "identity", identity);
		addOne(selector, "group", target::addGroups);
		addOne(selector, "node_id", target::addNodeIds);
		addOne(selector, "principal", target::addPrincipals);
		addNodeLabelObject(selector, target::addNodeLabels);
		if (selector.path("all").asBoolean(false)) {
			target.setAll(true);
		}
		return target.build();
	}

	private static void addAll(JsonNode selector, String key, Consumer<String> sink) {
		JsonNode array = selector.get(key);
		if (array == null || !array.isArray()) {
			return;
		}
		for (JsonNode element : array) {
			if (element.isString()) {
				sink.accept(element.stringValue());
			}
		}
	}

	private static void addOne(JsonNode selector, String key, Consumer<String> sink) {
		JsonNode value = selector.get(key);
		if (value != null && value.isString()) {
			sink.accept(value.stringValue());
		}
	}

	private static void addNodeLabelObject(JsonNode selector, Consumer<String> sink) {
		JsonNode label = selector.get("node_label");
		if (label == null || !label.isObject()) {
			return;
		}
		JsonNode key = label.get("key");
		JsonNode value = label.get("value");
		if (key != null && key.isString() && value != null && value.isString()) {
			sink.accept(key.stringValue() + "=" + value.stringValue());
		}
	}

	private static long epoch(Instant instant) {
		return instant == null ? 0L : instant.getEpochSecond();
	}

	private static String nullToEmpty(String value) {
		return value == null ? "" : value;
	}
}
