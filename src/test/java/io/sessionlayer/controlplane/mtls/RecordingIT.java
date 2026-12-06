package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.grpc.ManagedChannel;
import io.grpc.StatusRuntimeException;
import io.netty.handler.ssl.SslContext;
import io.sessionlayer.controlplane.audit.AuditChainTestSupport;
import io.sessionlayer.controlplane.audit.AuditChainVerifier;
import io.sessionlayer.controlplane.data.config.DpRule;
import io.sessionlayer.controlplane.data.config.DpRuleRepository;
import io.sessionlayer.controlplane.data.config.OperatorSettings;
import io.sessionlayer.controlplane.data.config.OperatorSettingsRepository;
import io.sessionlayer.controlplane.data.runtime.AuditEvent;
import io.sessionlayer.controlplane.data.runtime.AuditEventRepository;
import io.sessionlayer.controlplane.data.runtime.Node;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.data.runtime.RecordingRef;
import io.sessionlayer.controlplane.data.runtime.RecordingRefRepository;
import io.sessionlayer.controlplane.data.runtime.RecordingToken;
import io.sessionlayer.controlplane.data.runtime.RecordingTokenRepository;
import io.sessionlayer.controlplane.data.runtime.SessionLeaseRepository;
import io.sessionlayer.controlplane.data.runtime.SshSession;
import io.sessionlayer.controlplane.data.runtime.SshSessionRepository;
import io.sessionlayer.controlplane.gateway.SingleUseTokens;
import io.sessionlayer.controlplane.grpc.v1.AuthorizationGrpc;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeRequest;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeResponse;
import io.sessionlayer.controlplane.grpc.v1.BeginRecordingRequest;
import io.sessionlayer.controlplane.grpc.v1.BeginRecordingResponse;
import io.sessionlayer.controlplane.grpc.v1.Decision;
import io.sessionlayer.controlplane.grpc.v1.FileTransferAudit;
import io.sessionlayer.controlplane.grpc.v1.FinalizeRecordingRequest;
import io.sessionlayer.controlplane.grpc.v1.FinalizeRecordingResponse;
import io.sessionlayer.controlplane.grpc.v1.KeySealAlgorithm;
import io.sessionlayer.controlplane.grpc.v1.RecordingGrpc;
import io.sessionlayer.controlplane.grpc.v1.RecordingStatus;
import io.sessionlayer.controlplane.grpc.v1.RequestUploadRequest;
import io.sessionlayer.controlplane.grpc.v1.TunnelAudit;
import io.sessionlayer.controlplane.grpc.v1.UploadCredential;
import io.sessionlayer.controlplane.grpc.v1.WormMode;
import io.sessionlayer.controlplane.recording.RecordingStore.PresignedAccess;
import io.sessionlayer.controlplane.recording.SeaweedFsS3;
import io.sessionlayer.controlplane.recording.WormObjectStore;
import io.sessionlayer.controlplane.recording.WormProperties;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.S3Configuration;
import software.amazon.awssdk.services.s3.model.ObjectLockRetentionMode;
import software.amazon.awssdk.services.s3.model.S3Exception;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

class RecordingIT extends AbstractMtlsIT {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
	private static final String BUCKET = "recordings-" + UUID.randomUUID().toString().substring(0, 8);

	@org.springframework.test.context.DynamicPropertySource
	static void worm(org.springframework.test.context.DynamicPropertyRegistry registry) {
		SeaweedFsS3.register(registry, BUCKET);
	}

	@Autowired
	private NodeRepository nodes;
	@Autowired
	private DpRuleRepository dpRules;
	@Autowired
	private OperatorSettingsRepository operatorSettings;
	@Autowired
	private RecordingRefRepository recordings;
	@Autowired
	private RecordingTokenRepository recordingTokens;
	@Autowired
	private SshSessionRepository sshSessions;
	@Autowired
	private SessionLeaseRepository sessionLeases;
	@Autowired
	private AuditEventRepository audits;
	@Autowired
	private WormProperties wormProperties;
	@Autowired
	private WormObjectStore worm;

	@Test
	void beginThenRequestUploadLandsTheObject() throws Exception {
		byte[] customerKey = configureCustomerKey("kms://customer-1", "governance");
		String identity = "alice-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell", "exec"));
		EnrolledGateway gateway = enroll("gw-rec-" + unique());
		UUID sessionId = UUID.randomUUID();

		AuthorizeResponse authz = authorize(gateway, identity, nodeId, "deploy", "10.0.0.5", sessionId);
		assertThat(authz.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(authz.getRecordingToken()).isNotBlank();
		assertThat(authz.getRecordingToken()).isNotEqualTo(authz.getSessionToken());

		BeginRecordingResponse begin = beginRecording(gateway, authz.getRecordingToken());
		assertThat(begin.getRecordingId()).isNotBlank();
		assertThat(begin.getObjectKey())
				.isEqualTo("recordings/" + sessionId + "/" + begin.getRecordingId() + ".cast.enc");
		assertThat(begin.getWormMode()).isEqualTo(WormMode.WORM_MODE_GOVERNANCE);
		assertThat(begin.getCustomerKey().getAlgorithm())
				.isEqualTo(KeySealAlgorithm.KEY_SEAL_ALGORITHM_ECIES_P256_HKDF_SHA256_AES256GCM);
		assertThat(begin.getCustomerKey().getPublicKey().toByteArray()).isEqualTo(customerKey);
		assertThat(begin.getCustomerKey().getKeyRef()).isEqualTo("kms://customer-1");

		RecordingRef ref = recordings.findBySessionId(sessionId).block();
		assertThat(ref).isNotNull();
		assertThat(ref.objectKey()).isEqualTo(begin.getObjectKey());
		assertThat(ref.encryptionKeyRef()).isEqualTo("kms://customer-1");
		assertThat(ref.status()).isEqualTo("recording");
		assertThat(ref.wormMode()).isEqualTo("governance");
		assertThat(ref.retentionUntil()).isAfter(Instant.now());

		UploadCredential upload = requestUpload(gateway, begin.getRecordingId());
		assertThat(upload.getMethod()).isEqualTo("PUT");
		assertThat(upload.getUrl()).startsWith("http");
		assertThat(upload.getRequiredHeadersMap()).isNotEmpty();
		assertThat(upload.getExpiresAtEpochSeconds()).isGreaterThan(Instant.now().getEpochSecond());

		byte[] ciphertext = "sealed-asciicast-bytes".getBytes();
		assertThat(put(upload, ciphertext)).isEqualTo(200);
		try (S3Client admin = adminS3()) {
			long len = admin.headObject(b -> b.bucket(BUCKET).key(begin.getObjectKey())).contentLength();
			assertThat(len).isEqualTo(ciphertext.length);
		}
	}

	@Test
	void requestUploadIssuesAFreshCredentialAtUploadTime() throws Exception {
		configureCustomerKey("kms://customer-1", "governance");
		String identity = "ivan-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell"));
		EnrolledGateway gateway = enroll("gw-upload-" + unique());
		AuthorizeResponse authz = authorize(gateway, identity, nodeId, "deploy", "10.0.0.5", UUID.randomUUID());
		BeginRecordingResponse begin = beginRecording(gateway, authz.getRecordingToken());

		UploadCredential first = requestUpload(gateway, begin.getRecordingId());
		Thread.sleep(2000);
		UploadCredential second = requestUpload(gateway, begin.getRecordingId());
		assertThat(second.getExpiresAtEpochSeconds()).isGreaterThanOrEqualTo(first.getExpiresAtEpochSeconds());
		assertThat(second.getExpiresAtEpochSeconds()).isGreaterThan(Instant.now().getEpochSecond());
		assertThat(put(second, "bytes".getBytes())).isEqualTo(200);
	}

	@Test
	void requestUploadByANonOwnerGatewayIsRejected() {
		configureCustomerKey("kms://customer-1", "governance");
		String identity = "heidi-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell"));
		EnrolledGateway owner = enroll("gw-up-owner-" + unique());
		EnrolledGateway other = enroll("gw-up-other-" + unique());
		AuthorizeResponse authz = authorize(owner, identity, nodeId, "deploy", "10.0.0.5", UUID.randomUUID());
		BeginRecordingResponse begin = beginRecording(owner, authz.getRecordingToken());

		assertThatThrownBy(() -> requestUpload(other, begin.getRecordingId()))
				.isInstanceOf(StatusRuntimeException.class)
				.satisfies(e -> assertThat(((StatusRuntimeException) e).getStatus().getCode())
						.isEqualTo(io.grpc.Status.Code.PERMISSION_DENIED));
	}

	@Test
	void replayedRecordingTokenIsRejected() {
		configureCustomerKey("kms://customer-1", "governance");
		String identity = "bob-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell"));
		EnrolledGateway gateway = enroll("gw-replay-" + unique());
		AuthorizeResponse authz = authorize(gateway, identity, nodeId, "deploy", "10.0.0.5", UUID.randomUUID());

		beginRecording(gateway, authz.getRecordingToken());
		assertThatThrownBy(() -> beginRecording(gateway, authz.getRecordingToken()))
				.isInstanceOf(StatusRuntimeException.class)
				.satisfies(e -> assertThat(((StatusRuntimeException) e).getStatus().getCode())
						.isEqualTo(io.grpc.Status.Code.PERMISSION_DENIED));
	}

	@Test
	void crossGatewayRecordingTokenIsRejected() {
		configureCustomerKey("kms://customer-1", "governance");
		String identity = "carol-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell"));
		EnrolledGateway broker = enroll("gw-broker-" + unique());
		EnrolledGateway thief = enroll("gw-thief-" + unique());
		AuthorizeResponse authz = authorize(broker, identity, nodeId, "deploy", "10.0.0.5", UUID.randomUUID());

		assertThatThrownBy(() -> beginRecording(thief, authz.getRecordingToken()))
				.isInstanceOf(StatusRuntimeException.class)
				.satisfies(e -> assertThat(((StatusRuntimeException) e).getStatus().getCode())
						.isEqualTo(io.grpc.Status.Code.PERMISSION_DENIED));
	}

	@Test
	void expiredRecordingTokenIsRejected() {
		configureCustomerKey("kms://customer-1", "governance");
		EnrolledGateway gateway = enroll("gw-expired-" + unique());
		String raw = "raw-" + UUID.randomUUID();
		recordingTokens.save(RecordingToken.create(SingleUseTokens.hash(raw), gateway.gatewayId(), UUID.randomUUID(),
				UUID.randomUUID(), "deploy", "10.0.0.5", Instant.now().minusSeconds(60))).block();

		assertThatThrownBy(() -> beginRecording(gateway, raw)).isInstanceOf(StatusRuntimeException.class)
				.satisfies(e -> assertThat(((StatusRuntimeException) e).getStatus().getCode())
						.isEqualTo(io.grpc.Status.Code.PERMISSION_DENIED));
	}

	@Test
	void noCustomerKeyConfiguredFailsClosed() {
		clearCustomerKey();
		EnrolledGateway gateway = enroll("gw-nokey-" + unique());
		AuthorizeResponse authz = authorizeFresh(gateway);
		assertBeginFailsClosed(gateway, authz.getRecordingToken());
	}

	@Test
	void invalidCustomerKeyFailsClosed() {
		writeSettings("not-a-public-key".getBytes(), "kms://bad", "governance");
		EnrolledGateway gateway = enroll("gw-badkey-" + unique());
		AuthorizeResponse authz = authorizeFresh(gateway);
		assertBeginFailsClosed(gateway, authz.getRecordingToken());
	}

	@Test
	void finalizeCommitsIntegrityAndCorrelatesSftpAudit() throws Exception {
		byte[] customerKey = configureCustomerKey("kms://customer-1", "governance");
		String identity = "erin-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell", "sftp"));
		EnrolledGateway gateway = enroll("gw-final-" + unique());
		UUID sessionId = UUID.randomUUID();
		AuthorizeResponse authz = authorize(gateway, identity, nodeId, "deploy", "10.0.0.5", sessionId);
		BeginRecordingResponse begin = beginRecording(gateway, authz.getRecordingToken());

		String head = "sha256:" + "a".repeat(64);
		String digest = "sha256:" + "b".repeat(64);
		FinalizeRecordingRequest finalize = FinalizeRecordingRequest.newBuilder().setRecordingId(begin.getRecordingId())
				.setStatus(RecordingStatus.RECORDING_STATUS_FINALIZED).setHashChainHead(head).setContentDigest(digest)
				.setByteLen(4096)
				.addSftpAudit(FileTransferAudit.newBuilder().setOperation("write").setPath("/etc/app.conf")
						.setDirection("upload").setSize(128).setSha256("sha256:" + "c".repeat(64)).build())
				.build();
		FinalizeRecordingResponse response = finalizeRecording(gateway, finalize);
		assertThat(response.getStatus()).isEqualTo(RecordingStatus.RECORDING_STATUS_FINALIZED);

		RecordingRef ref = recordings.findBySessionId(sessionId).block();
		assertThat(ref.status()).isEqualTo("finalized");
		assertThat(ref.hashChainHead()).isEqualTo(head);
		assertThat(ref.contentDigest()).isEqualTo(digest);
		assertThat(ref.sizeBytes()).isEqualTo(4096L);
		// W-27: stamped at BeginRecording - the SLREC2 kid of the key handed out,
		// which for a canonical key is the SHA-256 of its encoding.
		assertThat(ref.containerFormat()).isEqualTo("slrec2");
		assertThat(ref.kid()).isEqualTo(java.util.HexFormat.of()
				.formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(customerKey)));

		List<AuditEvent> events = audits.findBySessionId(sessionId).collectList().block();
		List<String> actions = events.stream().map(AuditEvent::action).toList();
		assertThat(actions).contains("recording.begin", "sftp.write", "recording.finalize");
		AuditEvent sftp = events.stream().filter(e -> e.action().equals("sftp.write")).findFirst().orElseThrow();
		assertThat(sftp.detail().get("path").asString()).isEqualTo("/etc/app.conf");
		assertThat(sftp.detail().get("direction").asString()).isEqualTo("upload");
		// Nothing was left out, so the finalize event claims no omission.
		AuditEvent finalized = events.stream().filter(e -> e.action().equals("recording.finalize")).findFirst()
				.orElseThrow();
		assertThat(finalized.detail().has("sftp_audit_omitted")).isFalse();
		assertThat(finalized.detail().has("tunnel_audit_omitted")).isFalse();
	}

	// W-44: a busy SFTP session's finalize used to exceed the 64 KiB inbound cap,
	// so the gRPC layer refused it before the CP ever saw it and the recording
	// stayed non-terminal with no file-transfer audit at all.
	@Test
	void aFinalizeWithAThousandFileTransfersFitsAndRecordsWhatTheGatewayLeftOut() {
		configureCustomerKey("kms://customer-1", "governance");
		String identity = "oscar-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell", "sftp"));
		EnrolledGateway gateway = enroll("gw-bulk-" + unique());
		UUID sessionId = UUID.randomUUID();
		AuthorizeResponse authz = authorize(gateway, identity, nodeId, "deploy", "10.0.0.5", sessionId);
		BeginRecordingResponse begin = beginRecording(gateway, authz.getRecordingToken());

		FinalizeRecordingRequest.Builder builder = FinalizeRecordingRequest.newBuilder()
				.setRecordingId(begin.getRecordingId()).setStatus(RecordingStatus.RECORDING_STATUS_FINALIZED)
				.setHashChainHead("sha256:" + "a".repeat(64)).setContentDigest("sha256:" + "b".repeat(64))
				.setByteLen(1 << 20).setSftpAuditOmitted(17).setTunnelAuditOmitted(3);
		for (int i = 0; i < 1000; i++) {
			builder.addSftpAudit(FileTransferAudit.newBuilder().setOperation("write")
					.setPath(String.format("/srv/releases/2026-12-06/build-%04d/artifact.tar.gz", i))
					.setDirection("upload").setSize(4096L + i).setSha256(String.format("sha256:%064x", i)).build());
		}
		FinalizeRecordingRequest finalize = builder.build();
		assertThat(finalize.getSerializedSize()).isGreaterThan(2 * 64 * 1024).isLessThan(4 * 1024 * 1024);

		assertThat(finalizeRecording(gateway, finalize).getStatus())
				.isEqualTo(RecordingStatus.RECORDING_STATUS_FINALIZED);

		assertThat(recordings.findBySessionId(sessionId).block().status()).isEqualTo("finalized");
		List<AuditEvent> events = audits.findBySessionId(sessionId).collectList().block();
		assertThat(events.stream().filter(e -> e.action().equals("sftp.write")).count()).isEqualTo(1000L);
		AuditEvent finalized = events.stream().filter(e -> e.action().equals("recording.finalize")).findFirst()
				.orElseThrow();
		assertThat(finalized.detail().get("sftp_audit_omitted").asString()).isEqualTo("17");
		assertThat(finalized.detail().get("tunnel_audit_omitted").asString()).isEqualTo("3");
	}

	// The contract's bound: 4096 file-transfer and 4096 tunnel entries. The Gateway
	// gives FinalizeRecording a 10 s deadline and retries the whole call on expiry,
	// and a call that overruns rolls back, so the finalize must complete in one
	// attempt inside it - with every row on one valid chain, in capture order.
	@Test
	void aFinalizeAtTheContractBoundCompletesInsideTheGatewayDeadline() {
		AuditChainTestSupport.Checkpoint start = AuditChainTestSupport.checkpoint(audits);
		configureCustomerKey("kms://customer-1", "governance");
		String identity = "peter-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell", "sftp", "port_forward_local"));
		EnrolledGateway gateway = enroll("gw-bound-" + unique());
		UUID sessionId = UUID.randomUUID();
		AuthorizeResponse authz = authorize(gateway, identity, nodeId, "deploy", "10.0.0.5", sessionId);
		BeginRecordingResponse begin = beginRecording(gateway, authz.getRecordingToken());

		FinalizeRecordingRequest.Builder builder = FinalizeRecordingRequest.newBuilder()
				.setRecordingId(begin.getRecordingId()).setStatus(RecordingStatus.RECORDING_STATUS_FINALIZED)
				.setHashChainHead("sha256:" + "a".repeat(64)).setContentDigest("sha256:" + "b".repeat(64))
				.setByteLen(1 << 24);
		for (int i = 0; i < 4096; i++) {
			builder.addSftpAudit(FileTransferAudit.newBuilder().setOperation("write")
					.setPath(String.format("/srv/releases/build-%04d/artifact.tar.gz", i)).setDirection("upload")
					.setSize(4096L + i).setSha256(String.format("sha256:%064x", i)).build());
			builder.addTunnelAudit(TunnelAudit.newBuilder().setCapability("port_forward_local").setDirection("local")
					.setTarget(String.format("db-%04d.internal:5432", i)).setBytesIn(2048).setBytesOut(512)
					.setDurationSeconds(30).build());
		}
		FinalizeRecordingRequest finalize = builder.build();
		assertThat(finalize.getSerializedSize()).isLessThan(4 * 1024 * 1024);

		FinalizeRecordingResponse response = onChannel(gateway, channel -> RecordingGrpc.newBlockingStub(channel)
				.withDeadlineAfter(10, java.util.concurrent.TimeUnit.SECONDS).finalizeRecording(finalize));
		assertThat(response.getStatus()).isEqualTo(RecordingStatus.RECORDING_STATUS_FINALIZED);

		List<AuditEvent> events = audits.findBySessionId(sessionId).collectList().block().stream()
				.sorted(java.util.Comparator.comparing(AuditEvent::seq)).toList();
		List<String> transfers = events.stream().filter(e -> e.action().equals("sftp.write")).map(AuditEvent::subject)
				.toList();
		List<String> tunnels = events.stream().filter(e -> e.action().equals("port_forward.closed"))
				.map(AuditEvent::subject).toList();
		assertThat(transfers).hasSize(4096).first().isEqualTo("/srv/releases/build-0000/artifact.tar.gz");
		assertThat(transfers).isEqualTo(finalize.getSftpAuditList().stream().map(FileTransferAudit::getPath).toList());
		assertThat(tunnels).isEqualTo(finalize.getTunnelAuditList().stream().map(TunnelAudit::getTarget).toList());
		assertThat(AuditChainVerifier.verify(AuditChainTestSupport.chainSince(audits, start)).valid()).isTrue();
	}

	// Tunnel audit rows are metadata-only; a capability outside the forwarding
	// vocabulary can neither forge an action nor violate the capabilities column
	// CHECK.
	@Test
	void finalizeCorrelatesTunnelAuditAsClosedMetadataRows() {
		configureCustomerKey("kms://customer-1", "governance");
		String identity = "fred-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell", "port_forward_local", "x11"));
		EnrolledGateway gateway = enroll("gw-tunnel-" + unique());
		UUID sessionId = UUID.randomUUID();
		AuthorizeResponse authz = authorize(gateway, identity, nodeId, "deploy", "10.0.0.5", sessionId);
		BeginRecordingResponse begin = beginRecording(gateway, authz.getRecordingToken());

		FinalizeRecordingRequest finalize = FinalizeRecordingRequest.newBuilder().setRecordingId(begin.getRecordingId())
				.setStatus(RecordingStatus.RECORDING_STATUS_FINALIZED).setHashChainHead("sha256:" + "a".repeat(64))
				.setContentDigest("sha256:" + "b".repeat(64)).setByteLen(1024)
				.addTunnelAudit(TunnelAudit.newBuilder().setCapability("port_forward_local").setDirection("local")
						.setTarget("db.internal:5432").setBytesIn(2048).setBytesOut(512).setDurationSeconds(30).build())
				.addTunnelAudit(TunnelAudit.newBuilder().setCapability("x11").setDirection("x11").setBytesIn(64)
						.setBytesOut(128).setDurationSeconds(5).build())
				.addTunnelAudit(
						TunnelAudit.newBuilder().setCapability("not-a-capability").setDirection("local").build())
				.build();
		finalizeRecording(gateway, finalize);

		List<AuditEvent> events = audits.findBySessionId(sessionId).collectList().block();

		AuditEvent forward = events.stream().filter(e -> "port_forward.closed".equals(e.action())).findFirst()
				.orElseThrow();
		assertThat(forward.subject()).isEqualTo("db.internal:5432");
		assertThat(forward.capabilities()).containsExactly("port_forward_local");
		assertThat(forward.detail().get("direction").asString()).isEqualTo("local");
		assertThat(forward.detail().get("bytes_in").asString()).isEqualTo("2048");
		assertThat(forward.detail().get("bytes_out").asString()).isEqualTo("512");
		assertThat(forward.detail().get("duration_seconds").asString()).isEqualTo("30");

		AuditEvent x11 = events.stream().filter(e -> "x11_forward.closed".equals(e.action())).findFirst().orElseThrow();
		assertThat(x11.subject()).isEqualTo("x11");
		assertThat(x11.capabilities()).containsExactly("x11");
		assertThat(x11.detail().get("target")).isNull();

		AuditEvent unknown = events.stream().filter(e -> "tunnel.unknown".equals(e.action())).findFirst().orElseThrow();
		assertThat(unknown.capabilities()).isNull();
		assertThat(unknown.detail().get("capability").asString()).isEqualTo("unknown");
	}

	@Test
	void finalizeMarksTheOwningSessionEndedAndReleasesTheLease() {
		configureCustomerKey("kms://customer-1", "governance");
		String identity = "victor-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell"));
		EnrolledGateway gateway = enroll("gw-endreason-" + unique());
		UUID sessionId = UUID.randomUUID();
		AuthorizeResponse authz = authorize(gateway, identity, nodeId, "deploy", "10.0.0.5", sessionId);
		BeginRecordingResponse begin = beginRecording(gateway, authz.getRecordingToken());

		assertThat(sshSessions.findById(sessionId).block().endedAt()).isNull();
		assertThat(sessionLeases.countLiveByIdentity(identity, Instant.now()).block()).isEqualTo(1L);

		finalizeRecording(gateway, FinalizeRecordingRequest.newBuilder().setRecordingId(begin.getRecordingId())
				.setStatus(RecordingStatus.RECORDING_STATUS_FINALIZED).setByteLen(1).build());

		SshSession ended = sshSessions.findById(sessionId).block();
		assertThat(ended.endedAt()).isNotNull();
		assertThat(ended.endReason()).isEqualTo("closed");
		assertThat(sessionLeases.countLiveByIdentity(identity, Instant.now()).block()).isEqualTo(0L);

		Instant firstEnd = ended.endedAt();
		finalizeRecording(gateway, FinalizeRecordingRequest.newBuilder().setRecordingId(begin.getRecordingId())
				.setStatus(RecordingStatus.RECORDING_STATUS_FINALIZED).setByteLen(1).build());
		assertThat(sshSessions.findById(sessionId).block().endedAt()).isEqualTo(firstEnd);
		assertThat(sessionLeases.countLiveByIdentity(identity, Instant.now()).block()).isEqualTo(0L);
	}

	@Test
	void finalizePersistsTheObjectVersionIdAndCannotRepointIt() {
		configureCustomerKey("kms://customer-1", "governance");
		String identity = "peggy-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell"));
		EnrolledGateway gateway = enroll("gw-ver-" + unique());
		UUID sessionId = UUID.randomUUID();
		AuthorizeResponse authz = authorize(gateway, identity, nodeId, "deploy", "10.0.0.5", sessionId);
		BeginRecordingResponse begin = beginRecording(gateway, authz.getRecordingToken());

		finalizeRecording(gateway, FinalizeRecordingRequest.newBuilder().setRecordingId(begin.getRecordingId())
				.setStatus(RecordingStatus.RECORDING_STATUS_FINALIZED).setHashChainHead("sha256:" + "a".repeat(64))
				.setContentDigest("sha256:" + "b".repeat(64)).setByteLen(1).setObjectVersionId("ver-abc-123").build());
		RecordingRef ref = recordings.findBySessionId(sessionId).block();
		assertThat(ref.objectVersionId()).isEqualTo("ver-abc-123");

		// A same-status re-finalize with an EVIL version id is an idempotent no-op -
		// the
		// pinned version does not move (belt; the DB write-once trigger is the
		// suspenders).
		finalizeRecording(gateway, FinalizeRecordingRequest.newBuilder().setRecordingId(begin.getRecordingId())
				.setStatus(RecordingStatus.RECORDING_STATUS_FINALIZED).setObjectVersionId("ver-EVIL-999").build());
		assertThat(recordings.findBySessionId(sessionId).block().objectVersionId()).isEqualTo("ver-abc-123");
	}

	// A finalized recording is terminal - RequestUpload is refused so a
	// compromised/buggy Gateway can't shadow the WORM-locked object with a later
	// version to the same key.
	@Test
	void requestUploadAfterFinalizeIsRefused() {
		configureCustomerKey("kms://customer-1", "governance");
		String identity = "trent-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell"));
		EnrolledGateway gateway = enroll("gw-final-noupload-" + unique());
		AuthorizeResponse authz = authorize(gateway, identity, nodeId, "deploy", "10.0.0.5", UUID.randomUUID());
		BeginRecordingResponse begin = beginRecording(gateway, authz.getRecordingToken());
		finalizeRecording(gateway, FinalizeRecordingRequest.newBuilder().setRecordingId(begin.getRecordingId())
				.setStatus(RecordingStatus.RECORDING_STATUS_FINALIZED).setHashChainHead("sha256:" + "a".repeat(64))
				.setContentDigest("sha256:" + "b".repeat(64)).setByteLen(1).build());

		assertThatThrownBy(() -> requestUpload(gateway, begin.getRecordingId()))
				.isInstanceOf(StatusRuntimeException.class)
				.satisfies(e -> assertThat(((StatusRuntimeException) e).getStatus().getCode())
						.isEqualTo(io.grpc.Status.Code.PERMISSION_DENIED));
	}

	@Test
	void hostileSftpMetadataIsNormalized() {
		configureCustomerKey("kms://customer-1", "governance");
		String identity = "judy-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("sftp"));
		EnrolledGateway gateway = enroll("gw-hostile-" + unique());
		UUID sessionId = UUID.randomUUID();
		AuthorizeResponse authz = authorize(gateway, identity, nodeId, "deploy", "10.0.0.5", sessionId);
		BeginRecordingResponse begin = beginRecording(gateway, authz.getRecordingToken());

		String longPath = "/" + "a".repeat(9000);
		FinalizeRecordingRequest finalize = FinalizeRecordingRequest.newBuilder().setRecordingId(begin.getRecordingId())
				.setStatus(RecordingStatus.RECORDING_STATUS_FINALIZED).setByteLen(1)
				.addSftpAudit(FileTransferAudit.newBuilder().setOperation("rm -rf /; DROP TABLE").setPath(longPath)
						.setDirection("sideways").setSize(-5).setSha256("not-a-hash").build())
				.build();
		finalizeRecording(gateway, finalize);

		AuditEvent sftp = audits.findBySessionId(sessionId).collectList().block().stream()
				.filter(e -> e.action().startsWith("sftp.")).findFirst().orElseThrow();
		assertThat(sftp.action()).isEqualTo("sftp.unknown");
		assertThat(sftp.detail().get("direction").asString()).isEqualTo("unknown");
		assertThat(sftp.detail().has("sha256")).isFalse();
		assertThat(sftp.detail().get("path").asString().length()).isLessThanOrEqualTo(4096);
		assertThat(sftp.detail().get("size").asString()).isEqualTo("0");
	}

	@Test
	void refinalizeIsIdempotentNoOpButRejectsRelabel() {
		configureCustomerKey("kms://customer-1", "governance");
		String identity = "grace-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell", "sftp"));
		EnrolledGateway gateway = enroll("gw-refinal-" + unique());
		UUID sessionId = UUID.randomUUID();
		AuthorizeResponse authz = authorize(gateway, identity, nodeId, "deploy", "10.0.0.5", sessionId);
		BeginRecordingResponse begin = beginRecording(gateway, authz.getRecordingToken());

		String head = "sha256:" + "d".repeat(64);
		FinalizeRecordingRequest first = FinalizeRecordingRequest.newBuilder().setRecordingId(begin.getRecordingId())
				.setStatus(RecordingStatus.RECORDING_STATUS_FINALIZED).setHashChainHead(head).setByteLen(10)
				.addSftpAudit(FileTransferAudit.newBuilder().setOperation("write").setPath("/a").setDirection("upload")
						.setSize(1).build())
				.build();
		assertThat(finalizeRecording(gateway, first).getStatus()).isEqualTo(RecordingStatus.RECORDING_STATUS_FINALIZED);
		long afterFirst = audits.findBySessionId(sessionId).count().block();

		FinalizeRecordingRequest replay = FinalizeRecordingRequest.newBuilder().setRecordingId(begin.getRecordingId())
				.setStatus(RecordingStatus.RECORDING_STATUS_FINALIZED).setHashChainHead(head).setByteLen(10)
				.addSftpAudit(FileTransferAudit.newBuilder().setOperation("read").setPath("/b").setDirection("download")
						.setSize(2).build())
				.build();
		assertThat(finalizeRecording(gateway, replay).getStatus())
				.isEqualTo(RecordingStatus.RECORDING_STATUS_FINALIZED);
		assertThat(audits.findBySessionId(sessionId).count().block()).isEqualTo(afterFirst);

		FinalizeRecordingRequest relabel = FinalizeRecordingRequest.newBuilder().setRecordingId(begin.getRecordingId())
				.setStatus(RecordingStatus.RECORDING_STATUS_FAILED).setByteLen(0).build();
		assertThatThrownBy(() -> finalizeRecording(gateway, relabel)).isInstanceOf(StatusRuntimeException.class)
				.satisfies(e -> assertThat(((StatusRuntimeException) e).getStatus().getCode())
						.isEqualTo(io.grpc.Status.Code.FAILED_PRECONDITION));
	}

	@Test
	void finalizeByANonOwnerGatewayIsRejected() {
		configureCustomerKey("kms://customer-1", "governance");
		String identity = "frank-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell"));
		EnrolledGateway owner = enroll("gw-owner-" + unique());
		EnrolledGateway other = enroll("gw-other-" + unique());
		AuthorizeResponse authz = authorize(owner, identity, nodeId, "deploy", "10.0.0.5", UUID.randomUUID());
		BeginRecordingResponse begin = beginRecording(owner, authz.getRecordingToken());

		FinalizeRecordingRequest req = FinalizeRecordingRequest.newBuilder().setRecordingId(begin.getRecordingId())
				.setStatus(RecordingStatus.RECORDING_STATUS_FINALIZED).setByteLen(1).build();
		assertThatThrownBy(() -> finalizeRecording(other, req)).isInstanceOf(StatusRuntimeException.class)
				.satisfies(e -> assertThat(((StatusRuntimeException) e).getStatus().getCode())
						.isEqualTo(io.grpc.Status.Code.PERMISSION_DENIED));
	}

	@Test
	void complianceWormObjectCannotBeDeleted() throws Exception {
		String objectKey = "recordings/wormtest/" + UUID.randomUUID() + ".cast.enc";
		Instant retainUntil = Instant.now().plus(Duration.ofDays(1));
		PresignedAccess upload = worm.ensureReady().then(worm.presignUpload(objectKey, "compliance", retainUntil))
				.block();
		// The object-lock headers are part of the signature - surfaced so the uploader
		// replays them verbatim (the lock cannot be stripped).
		assertThat(upload.requiredHeaders().keySet().stream().map(String::toLowerCase))
				.anyMatch(h -> h.contains("object-lock-mode"));

		assertThat(putPresigned(upload, "immutable".getBytes())).isEqualTo(200);

		try (S3Client admin = adminS3()) {
			var retention = admin.getObjectRetention(b -> b.bucket(BUCKET).key(objectKey)).retention();
			assertThat(retention.mode()).isEqualTo(ObjectLockRetentionMode.COMPLIANCE);
			assertThat(retention.retainUntilDate()).isAfter(Instant.now());
			String versionId = admin.headObject(b -> b.bucket(BUCKET).key(objectKey)).versionId();
			assertThatThrownBy(() -> admin.deleteObject(b -> b.bucket(BUCKET).key(objectKey).versionId(versionId)))
					.isInstanceOf(S3Exception.class);
		}
	}

	private AuthorizeResponse authorize(EnrolledGateway gateway, String identity, UUID nodeId, String principal,
			String sourceIp, UUID sessionId) {
		AuthorizeRequest request = AuthorizeRequest.newBuilder().setIdentity(identity).setNodeId(nodeId.toString())
				.setRequestedPrincipal(principal).setSourceIp(sourceIp).setSessionId(sessionId.toString()).build();
		return onChannel(gateway, channel -> AuthorizationGrpc.newBlockingStub(channel).authorize(request));
	}

	private AuthorizeResponse authorizeFresh(EnrolledGateway gateway) {
		String identity = "user-" + unique();
		UUID nodeId = seedProdNode();
		seedAllow(identity, List.of("deploy"), List.of("shell"));
		return authorize(gateway, identity, nodeId, "deploy", "10.0.0.5", UUID.randomUUID());
	}

	private void assertBeginFailsClosed(EnrolledGateway gateway, String recordingToken) {
		assertThatThrownBy(() -> beginRecording(gateway, recordingToken)).isInstanceOf(StatusRuntimeException.class)
				.satisfies(e -> assertThat(((StatusRuntimeException) e).getStatus().getCode())
						.isEqualTo(io.grpc.Status.Code.FAILED_PRECONDITION));
	}

	private BeginRecordingResponse beginRecording(EnrolledGateway gateway, String recordingToken) {
		BeginRecordingRequest request = BeginRecordingRequest.newBuilder().setRecordingToken(recordingToken).build();
		return onChannel(gateway, channel -> RecordingGrpc.newBlockingStub(channel).beginRecording(request));
	}

	private UploadCredential requestUpload(EnrolledGateway gateway, String recordingId) {
		RequestUploadRequest request = RequestUploadRequest.newBuilder().setRecordingId(recordingId).build();
		return onChannel(gateway, channel -> RecordingGrpc.newBlockingStub(channel).requestUpload(request)).getUpload();
	}

	private FinalizeRecordingResponse finalizeRecording(EnrolledGateway gateway, FinalizeRecordingRequest request) {
		return onChannel(gateway, channel -> RecordingGrpc.newBlockingStub(channel).finalizeRecording(request));
	}

	private <T> T onChannel(EnrolledGateway gateway, java.util.function.Function<ManagedChannel, T> call) {
		SslContext ssl = MtlsTestSupport.clientSslContext(caCertificate(), gateway.certificate(),
				gateway.keyPair().getPrivate());
		ManagedChannel channel = MtlsTestSupport.channel(grpcPort(), ssl);
		try {
			return call.apply(channel);
		} finally {
			shutdown(channel);
		}
	}

	private int put(UploadCredential upload, byte[] body) throws Exception {
		HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(upload.getUrl())).method(upload.getMethod(),
				HttpRequest.BodyPublishers.ofByteArray(body));
		upload.getRequiredHeadersMap().forEach((name, value) -> {
			if (!isRestricted(name)) {
				request.header(name, value);
			}
		});
		return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
	}

	private int putPresigned(PresignedAccess upload, byte[] body) throws Exception {
		HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(upload.url())).method(upload.method(),
				HttpRequest.BodyPublishers.ofByteArray(body));
		upload.requiredHeaders().forEach((name, value) -> {
			if (!isRestricted(name)) {
				request.header(name, value);
			}
		});
		return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
	}

	// The JDK HttpClient manages host/content-length itself (they are restricted);
	// the
	// signed host equals the URL host, so letting the client set it keeps the
	// signature.
	private static boolean isRestricted(String header) {
		return header.equalsIgnoreCase("host") || header.equalsIgnoreCase("content-length");
	}

	private S3Client adminS3() {
		return S3Client.builder().region(Region.of(wormProperties.getRegion()))
				.endpointOverride(URI.create(wormProperties.getEndpoint()))
				.credentialsProvider(StaticCredentialsProvider.create(
						AwsBasicCredentials.create(wormProperties.getAccessKey(), wormProperties.getSecretKey())))
				.serviceConfiguration(S3Configuration.builder().pathStyleAccessEnabled(true).build()).build();
	}

	private byte[] configureCustomerKey(String keyRef, String wormMode) {
		byte[] der = MtlsTestSupport.generateEcKeyPair().getPublic().getEncoded();
		writeSettings(der, keyRef, wormMode);
		return der;
	}

	private void clearCustomerKey() {
		writeSettings(null, null, "governance");
	}

	private void writeSettings(byte[] publicKey, String keyRef, String wormMode) {
		OperatorSettings base = operatorSettings.findSingleton()
				.switchIfEmpty(operatorSettings.save(OperatorSettings.defaults())).block();
		OperatorSettings updated = new OperatorSettings(base.id(), base.singleton(), base.kekReference(),
				base.defaultCaBackend(), base.auditRetentionDays(), wormMode, base.otpTtlSeconds(),
				base.defaultMaxSessionSeconds(), base.defaultIdleTimeoutSeconds(), base.defaultMaxConcurrentSessions(),
				base.bootstrapAdminSubject(), base.bootstrapCredentialHash(), base.bootstrapCompleted(),
				base.bootstrapCompletedAt(), publicKey, "ecies_p256", keyRef, 365, true, base.origin(), base.version(),
				base.createdAt(), base.updatedAt());
		operatorSettings.save(updated).block();
	}

	private UUID seedProdNode() {
		ObjectNode labels = JSON.objectNode().put("env", "prod");
		return nodes.save(Node.create("node-" + unique(), null, labels, "agent", "active", null)).map(Node::id).block();
	}

	private void seedAllow(String identity, List<String> principals, List<String> capabilities) {
		ObjectNode identitySelector = JSON.objectNode();
		identitySelector.set("identities", JSON.arrayNode().add(identity));
		ObjectNode labelSelector = JSON.objectNode();
		labelSelector.set("env", JSON.objectNode().put("op", "eq").put("value", "prod"));
		dpRules.save(DpRule.create("rule-" + unique(), identitySelector, labelSelector, null, principals, 3600,
				capabilities, "allow", "api")).block();
	}

	private static String unique() {
		return UUID.randomUUID().toString().substring(0, 8);
	}
}
