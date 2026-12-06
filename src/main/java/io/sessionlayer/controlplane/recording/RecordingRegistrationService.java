package io.sessionlayer.controlplane.recording;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.configapi.OperatorSettingsConfigService;
import io.sessionlayer.controlplane.data.Uuids;
import io.sessionlayer.controlplane.data.config.OperatorSettingsRepository;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.data.runtime.RecordingRef;
import io.sessionlayer.controlplane.data.runtime.RecordingRefRepository;
import io.sessionlayer.controlplane.data.runtime.SessionLeaseRepository;
import io.sessionlayer.controlplane.data.runtime.SshSession;
import io.sessionlayer.controlplane.data.runtime.SshSessionRepository;
import io.sessionlayer.controlplane.gateway.GatewayRequestException;
import io.sessionlayer.controlplane.gateway.GatewayRequestException.Reason;
import io.sessionlayer.controlplane.recording.RecordingStore.PresignedAccess;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.reactive.TransactionalOperator;
import reactor.core.publisher.Mono;
import reactor.util.retry.Retry;
import tools.jackson.databind.JsonNode;

@Service
public class RecordingRegistrationService {

	private static final Logger LOG = LoggerFactory.getLogger(RecordingRegistrationService.class);

	private static final String KEY_ALGO_DEFAULT = "ecies_p256";
	private static final String DEFAULT_KEY_REF = "customer-recording-key";
	private static final Set<String> TERMINAL_STATUSES = Set.of("finalized", "truncated", "failed");
	private static final Pattern SHA256_REF = Pattern.compile("^sha256:[0-9a-f]{64}$");

	private final RecordingTokenService recordingTokens;
	private final OperatorSettingsRepository operatorSettings;
	private final SshSessionRepository sshSessions;
	private final SessionLeaseRepository sessionLeases;
	private final RecordingRefRepository recordings;
	private final NodeRepository nodes;
	private final RecordingStore worm;
	private final AuditEventStore audit;
	private final TransactionalOperator tx;

	public RecordingRegistrationService(RecordingTokenService recordingTokens,
			OperatorSettingsRepository operatorSettings, SshSessionRepository sshSessions,
			SessionLeaseRepository sessionLeases, RecordingRefRepository recordings, NodeRepository nodes,
			RecordingStore worm, AuditEventStore audit, TransactionalOperator tx) {
		this.recordingTokens = recordingTokens;
		this.operatorSettings = operatorSettings;
		this.sshSessions = sshSessions;
		this.sessionLeases = sessionLeases;
		this.recordings = recordings;
		this.nodes = nodes;
		this.worm = worm;
		this.audit = audit;
		this.tx = tx;
	}

	public Mono<RecordingRegistration> beginRecording(UUID callerGatewayId, String recordingToken,
			RecordingRequestContext context) {
		if (callerGatewayId == null) {
			return Mono.error(refused());
		}
		// Fail closed when recording is un-provisioned: no operator_settings singleton,
		// no customer key, or an unusable key. Keystroke capture is always on, so a
		// session that would store keystrokes it can't seal must never start.
		Mono<RecordingRegistration> body = operatorSettings.findSingleton().switchIfEmpty(Mono.error(notProvisioned()))
				.flatMap(settings -> {
					byte[] publicKey = settings.recordingCustomerPublicKey();
					String algorithm = settings.recordingKeySealAlgorithm() != null
							? settings.recordingKeySealAlgorithm()
							: KEY_ALGO_DEFAULT;
					if (publicKey == null || publicKey.length == 0
							|| !CustomerPublicKeys.isValid(publicKey, algorithm)) {
						return Mono.error(notProvisioned());
					}
					String keyRef = settings.recordingKeyRef() != null ? settings.recordingKeyRef() : DEFAULT_KEY_REF;
					String wormMode = settings.defaultWormMode();
					// Clamped at both ends. The floor stops a mis-set 0 yielding a lock that
					// expires immediately; the ceiling stops a value large enough to overflow
					// the retain-until timestamp, which would fail every recording and so
					// refuse every session - and retention only ratchets upward, so the API
					// could not undo it.
					int retentionDays = Math.clamp(settings.recordingRetentionDays(), 1,
							OperatorSettingsConfigService.MAX_RETENTION_DAYS);
					Instant retentionUntil = Instant.now().plus(Duration.ofDays(retentionDays));
					return register(callerGatewayId, recordingToken, context, publicKey, keyRef, algorithm, wormMode,
							retentionUntil);
				});
		return tx.transactional(body).onErrorResume(
				error -> failureAudit("recording.begin", callerGatewayId, error).then(Mono.error(error)));
	}

	private Mono<RecordingRegistration> register(UUID caller, String recordingToken, RecordingRequestContext context,
			byte[] publicKey, String keyRef, String algorithm, String wormMode, Instant retentionUntil) {
		return recordingTokens.consume(recordingToken, caller, context).flatMap(token -> sshSessions
				.findById(token.sessionId()).switchIfEmpty(Mono.error(notProvisioned())).flatMap(session -> {
					// Break-glass recording is MANDATORY strict and not configurable-off,
					// keyed on the ACCESS MODEL directly: re-assert a usable customer key for
					// a break-glass session so a future best-effort/downgrade recording path can
					// never apply to break-glass. Today it is redundant with the fail-closed key
					// check in beginRecording (every recording is sealed to the key or the session
					// never starts) - by design; the Gateway also forces strict from the signed
					// access model.
					if ("breakglass".equals(session.accessModel()) && (publicKey == null || publicKey.length == 0
							|| !CustomerPublicKeys.isValid(publicKey, algorithm))) {
						return Mono.error(notProvisioned());
					}
					UUID recordingId = Uuids.v7();
					String objectKey = objectKey(session.id(), recordingId);
					RecordingRef ref = RecordingRef.begin(recordingId, session.id(), objectKey, keyRef, wormMode,
							retentionUntil, CustomerPublicKeys.kid(publicKey));
					return nodeLabels(session.nodeId()).flatMap(labels -> recordings.save(ref)
							.then(audit.record(sessionEvent(session, labels, session.identity(), token.principal(),
									"recording.begin", "success")
									.detail(beginDetail(caller, recordingId, objectKey, wormMode, keyRef)).build()))
							.thenReturn(new RecordingRegistration(recordingId, objectKey, wormMode,
									new CustomerKeyMaterial(keyRef, publicKey, algorithm))));
				}));
	}

	public Mono<PresignedAccess> requestUpload(UUID callerGatewayId, UUID recordingId) {
		if (callerGatewayId == null || recordingId == null) {
			return Mono.error(refused());
		}
		Mono<PresignedAccess> body = recordings.findById(recordingId).switchIfEmpty(Mono.error(refused())).flatMap(
				ref -> sshSessions.findById(ref.sessionId()).switchIfEmpty(Mono.error(refused())).flatMap(session -> {
					if (!callerGatewayId.equals(session.gatewayId())) {
						return Mono.error(refused());
					}
					// A terminal recording gets NO fresh presigned PUT - else a
					// compromised/buggy Gateway could shadow the finalized,
					// WORM-locked object with a later version to the same key. Uploads
					// are only issued while the recording is still open.
					if (!"recording".equals(ref.status())) {
						return Mono.error(refused());
					}
					Instant retainUntil = ref.retentionUntil() != null
							? ref.retentionUntil()
							: Instant.now().plus(Duration.ofDays(1));
					return nodeLabels(session.nodeId()).flatMap(labels -> worm.ensureReady()
							.then(worm.presignUpload(ref.objectKey(), ref.wormMode(), retainUntil))
							.flatMap(upload -> audit.record(sessionEvent(session, labels, session.identity(),
									recordingId.toString(), "recording.upload", "success")
									.detail(uploadDetail(callerGatewayId, recordingId, ref.objectKey())).build())
									.thenReturn(upload)));
				}));
		return body.onErrorResume(
				error -> failureAudit("recording.upload", callerGatewayId, error).then(Mono.error(error)));
	}

	/**
	 * {@code sftpAuditOmitted} and {@code tunnelAuditOmitted} count the entries the
	 * Gateway captured but left out of the two lists to keep the request within its
	 * size budget (recording.proto). They are unsigned on the wire.
	 */
	public Mono<String> finalizeRecording(UUID callerGatewayId, UUID recordingId, String status, String hashChainHead,
			String contentDigest, String objectVersionId, long byteLen, List<FileTransferAuditEntry> sftpAudit,
			List<TunnelAuditEntry> tunnelAudit, long sftpAuditOmitted, long tunnelAuditOmitted) {
		if (callerGatewayId == null || recordingId == null) {
			return Mono.error(refused());
		}
		if (!TERMINAL_STATUSES.contains(status)) {
			return Mono.error(new GatewayRequestException(Reason.INVALID_ARGUMENT, "invalid recording status"));
		}
		if (sftpAudit != null && sftpAudit.size() > SftpAuditPolicy.MAX_BATCH) {
			return Mono.error(new GatewayRequestException(Reason.INVALID_ARGUMENT, "sftp audit batch too large"));
		}
		if (tunnelAudit != null && tunnelAudit.size() > TunnelAuditPolicy.MAX_BATCH) {
			return Mono.error(new GatewayRequestException(Reason.INVALID_ARGUMENT, "tunnel audit batch too large"));
		}
		String head = normalizedDigest(hashChainHead);
		String digest = normalizedDigest(contentDigest);
		// The object-store version id replay/export pins so a later shadow PUT to the
		// same key can't be served. Empty ⇒ null (an N-1 Gateway that predates the
		// field, or a non-versioned store).
		String versionId = (objectVersionId == null || objectVersionId.isBlank()) ? null : objectVersionId;
		Long size = byteLen > 0 ? byteLen : null;
		AtomicReference<RecordingRef> heldOnFinalize = new AtomicReference<>();
		Mono<String> body = recordings.findById(recordingId).switchIfEmpty(Mono.error(refused())).flatMap(
				ref -> sshSessions.findById(ref.sessionId()).switchIfEmpty(Mono.error(refused())).flatMap(session -> {
					heldOnFinalize.set(null);
					if (!callerGatewayId.equals(session.gatewayId())) {
						return Mono.error(refused());
					}
					if (!"recording".equals(ref.status())) {
						return ref.status().equals(status)
								? Mono.just(status)
								: Mono.error(new GatewayRequestException(Reason.FAILED_PRECONDITION,
										"recording already finalized"));
					}
					RecordingRef finalized = ref.finalized(head, digest, versionId, size, status);
					heldOnFinalize.set(finalized.legalHold() ? finalized : null);
					return nodeLabels(session.nodeId()).flatMap(labels -> recordings.save(finalized)
							.then(endSession(session, status))
							.then(writeTransferAndTunnelAudit(session, labels, sftpAudit, tunnelAudit))
							.then(audit.record(sessionEvent(session, labels, session.identity(), recordingId.toString(),
									"recording.finalize", finalizeOutcome(status))
									.detail(finalizeDetail(callerGatewayId, recordingId, status, byteLen, digest, head,
											sftpAuditOmitted, tunnelAuditOmitted))
									.build()))
							.thenReturn(status));
				}));
		// The Gateway fires NotifySessionEnd and FinalizeRecording concurrently
		// at teardown and both stamp ssh_session.ended_at - a lost @Version race here
		// would roll back the WHOLE finalize (terminal status + SFTP audit) with no
		// Gateway-side retry, leaving the recording permanently non-terminal. Retry
		// once: the re-read sees the session already ended and no-ops the stamp.
		return tx.transactional(body)
				.retryWhen(Retry.max(1).filter(OptimisticLockingFailureException.class::isInstance))
				.flatMap(finalStatus -> holdAtStorage(heldOnFinalize.get()).thenReturn(finalStatus));
	}

	// A legal hold placed while the session was still recording could only hold
	// the versions stored by then; the version finalize pins is held here, after
	// the commit (no object-store I/O inside the transaction). The metadata is
	// committed either way, so a failure is logged rather than failing the
	// Gateway's finalize; the database flag still refuses every delete, and
	// re-placing the hold holds the version.
	private Mono<Void> holdAtStorage(RecordingRef held) {
		if (held == null) {
			return Mono.empty();
		}
		return worm.setLegalHold(held.objectKey(), held.objectVersionId(), true).onErrorResume(error -> {
			LOG.warn("legal hold on finalized recording {} not applied in the object store (the database hold "
					+ "still refuses deletion; re-place the hold to retry): {}", held.id(), error.toString());
			return Mono.empty();
		});
	}

	// The first terminal finalize closes the owning session: it stamps
	// ended_at/end_reason AND releases the session_lease, freeing the identity's
	// concurrency slot (Authorize counts unreleased leases). end_reason is derived
	// from the recording's terminal status - it marks HOW the recording completed,
	// not the authoritative teardown cause (a Lock teardown's "why" lives in the
	// lock/audit trail).
	private Mono<Void> endSession(SshSession session, String status) {
		Instant now = Instant.now();
		Mono<Void> stampEnd = session.endedAt() == null
				? sshSessions.save(session.ended(now, sessionEndReason(status))).then()
				: Mono.empty();
		return stampEnd.then(sessionLeases.releaseBySessionId(session.id(), now)).then();
	}

	private static String sessionEndReason(String status) {
		return switch (status) {
			case "truncated" -> "truncated";
			case "failed" -> "error";
			default -> "closed";
		};
	}

	// One audit_event per decoded SFTP/SCP operation, metadata only,
	// normalized/validated at the boundary, correlated by session_id.
	// Sequential (concatMap) - one tx connection.
	private Mono<Void> writeTransferAndTunnelAudit(SshSession session, Map<String, String> nodeLabels,
			List<FileTransferAuditEntry> sftpAudit, List<TunnelAuditEntry> tunnelAudit) {
		List<AuditRecord> records = transferAndTunnelAudit(session, nodeLabels, sftpAudit, tunnelAudit);
		return records.isEmpty() ? Mono.empty() : audit.recordAll(records);
	}

	// One event per file-transfer entry, then one per tunnel, each list in capture
	// order. Written as one run of the audit chain: at the contract's bound (4096 +
	// 4096 entries) one round trip per row cannot finish inside the Gateway's
	// FinalizeRecording deadline, and a timed-out finalize rolls back whole.
	private static List<AuditRecord> transferAndTunnelAudit(SshSession session, Map<String, String> nodeLabels,
			List<FileTransferAuditEntry> sftpAudit, List<TunnelAuditEntry> tunnelAudit) {
		List<AuditRecord> records = new ArrayList<>();
		if (sftpAudit != null) {
			for (FileTransferAuditEntry raw : sftpAudit) {
				FileTransferAuditEntry entry = SftpAuditPolicy.normalize(raw);
				records.add(sessionEvent(session, nodeLabels, session.identity(), entry.path(),
						"sftp." + entry.operation(), "success").detail(transferDetail(entry)).build());
			}
		}
		if (tunnelAudit != null) {
			for (TunnelAuditEntry raw : tunnelAudit) {
				TunnelAuditEntry entry = TunnelAuditPolicy.normalize(raw);
				records.add(sessionEvent(session, nodeLabels, session.identity(),
						entry.target().isEmpty() ? entry.capability() : entry.target(), TunnelAuditPolicy.action(entry),
						"success")
						.capabilities(TunnelAuditPolicy.UNKNOWN.equals(entry.capability())
								? null
								: List.of(entry.capability()))
						.detail(tunnelDetail(entry)).build());
			}
		}
		return records;
	}

	private static Map<String, String> tunnelDetail(TunnelAuditEntry entry) {
		Map<String, String> detail = new HashMap<>();
		detail.put("capability", entry.capability());
		detail.put("direction", entry.direction());
		if (!entry.target().isEmpty()) {
			detail.put("target", entry.target());
		}
		detail.put("bytes_in", Long.toString(entry.bytesIn()));
		detail.put("bytes_out", Long.toString(entry.bytesOut()));
		detail.put("duration_seconds", Long.toString(entry.durationSeconds()));
		return detail;
	}

	// Every in-session recording event inherits the session's access model, its
	// node-label snapshot and the correlation key, so one correlation_id
	// search returns the recording (run/replay) alongside the connect + JIT
	// approval that authorized it - for a node-label-scoped auditor too.
	private static AuditRecord.Builder sessionEvent(SshSession session, Map<String, String> nodeLabels, String actor,
			String subject, String action, String outcome) {
		return AuditRecord.builder(actor, subject, action, outcome).session(session.id()).node(session.nodeId())
				.accessModel(session.accessModel()).nodeLabels(nodeLabels).correlationId(session.correlationId());
	}

	private Mono<Map<String, String>> nodeLabels(UUID nodeId) {
		if (nodeId == null) {
			return Mono.just(Map.of());
		}
		return nodes.findById(nodeId).map(node -> labelsOf(node.resolvedLabels())).defaultIfEmpty(Map.of());
	}

	private static Map<String, String> labelsOf(JsonNode resolvedLabels) {
		Map<String, String> labels = new HashMap<>();
		if (resolvedLabels != null && resolvedLabels.isObject()) {
			for (var entry : resolvedLabels.properties()) {
				labels.put(entry.getKey(), entry.getValue().asString());
			}
		}
		return labels;
	}

	// Best-effort, OUT-OF-BAND failure record: recording is mandatory, so a failed
	// Begin/RequestUpload must reach the audit stream, not just app logs.
	// Its own transaction (the main one rolled back); a lost audit write must not
	// mask the original error.
	private Mono<Void> failureAudit(String action, UUID caller, Throwable error) {
		Map<String, String> detail = new HashMap<>();
		detail.put("gateway_id", caller == null ? "unknown" : caller.toString());
		detail.put("reason", reasonCode(error));
		return audit.record(caller == null ? "unknown" : caller.toString(), null, action, "failure", null, null, detail)
				.onErrorResume(auditError -> {
					LOG.error("{} failure-audit write failed (original error still raised): {}", action,
							auditError.toString());
					return Mono.empty();
				});
	}

	private static String reasonCode(Throwable error) {
		return error instanceof GatewayRequestException request
				? request.reason().name()
				: error.getClass().getSimpleName();
	}

	private static String objectKey(UUID sessionId, UUID recordingId) {
		return "recordings/" + sessionId + "/" + recordingId + ".cast.enc";
	}

	private static Map<String, String> beginDetail(UUID caller, UUID recordingId, String objectKey, String wormMode,
			String keyRef) {
		Map<String, String> detail = new HashMap<>();
		detail.put("gateway_id", caller.toString());
		detail.put("recording_id", recordingId.toString());
		detail.put("object_key", objectKey);
		detail.put("worm_mode", wormMode);
		detail.put("key_ref", keyRef);
		return detail;
	}

	private static Map<String, String> uploadDetail(UUID caller, UUID recordingId, String objectKey) {
		Map<String, String> detail = new HashMap<>();
		detail.put("gateway_id", caller.toString());
		detail.put("recording_id", recordingId.toString());
		detail.put("object_key", objectKey);
		return detail;
	}

	private static Map<String, String> finalizeDetail(UUID caller, UUID recordingId, String status, long byteLen,
			String digest, String head, long sftpAuditOmitted, long tunnelAuditOmitted) {
		Map<String, String> detail = new HashMap<>();
		detail.put("gateway_id", caller.toString());
		detail.put("recording_id", recordingId.toString());
		detail.put("status", status);
		detail.put("byte_len", Long.toString(byteLen));
		if (digest != null) {
			detail.put("content_digest", digest);
		}
		if (head != null) {
			detail.put("hash_chain_head", head);
		}
		// The only record that the session's sftp.* or tunnel events are incomplete
		// (audit/actions.md); absent means the Gateway sent every entry it captured.
		if (sftpAuditOmitted != 0) {
			detail.put("sftp_audit_omitted", Long.toUnsignedString(sftpAuditOmitted));
		}
		if (tunnelAuditOmitted != 0) {
			detail.put("tunnel_audit_omitted", Long.toUnsignedString(tunnelAuditOmitted));
		}
		return detail;
	}

	private static Map<String, String> transferDetail(FileTransferAuditEntry entry) {
		Map<String, String> detail = new HashMap<>();
		detail.put("path", entry.path());
		detail.put("direction", entry.direction());
		detail.put("size", Long.toString(entry.size()));
		if (entry.sha256() != null) {
			detail.put("sha256", entry.sha256());
		}
		return detail;
	}

	private static String finalizeOutcome(String status) {
		return "failed".equals(status) ? "failure" : "success";
	}

	private static String normalizedDigest(String value) {
		if (value == null || value.isBlank()) {
			return null;
		}
		String trimmed = value.trim();
		if (!SHA256_REF.matcher(trimmed).matches()) {
			throw new GatewayRequestException(Reason.INVALID_ARGUMENT, "invalid digest");
		}
		return trimmed;
	}

	private static GatewayRequestException refused() {
		return new GatewayRequestException(Reason.PERMISSION_DENIED, "recording request refused");
	}

	private static GatewayRequestException notProvisioned() {
		return new GatewayRequestException(Reason.FAILED_PRECONDITION, "recording is not provisioned");
	}
}
