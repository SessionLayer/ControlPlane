package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import io.grpc.ManagedChannel;
import io.netty.handler.ssl.SslContext;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.breakglass.BreakglassCredentialService;
import io.sessionlayer.controlplane.ca.wire.SshWriter;
import io.sessionlayer.controlplane.data.config.DpRule;
import io.sessionlayer.controlplane.data.config.DpRuleRepository;
import io.sessionlayer.controlplane.data.runtime.AccessLock;
import io.sessionlayer.controlplane.data.runtime.AccessLockRepository;
import io.sessionlayer.controlplane.data.runtime.Node;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.data.runtime.Pin;
import io.sessionlayer.controlplane.data.runtime.PinRepository;
import io.sessionlayer.controlplane.device.DeviceFlowService;
import io.sessionlayer.controlplane.gateway.SingleUseTokens;
import io.sessionlayer.controlplane.grpc.v1.AuthorizationGrpc;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeRequest;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeResponse;
import io.sessionlayer.controlplane.grpc.v1.Decision;
import io.sessionlayer.controlplane.grpc.v1.DeviceFlowStatus;
import io.sessionlayer.controlplane.grpc.v1.OuterLegAuthGrpc;
import io.sessionlayer.controlplane.grpc.v1.PollDeviceFlowRequest;
import io.sessionlayer.controlplane.grpc.v1.PollDeviceFlowResponse;
import io.sessionlayer.controlplane.grpc.v1.ResolveOtpRequest;
import io.sessionlayer.controlplane.grpc.v1.ResolveOtpResponse;
import io.sessionlayer.controlplane.grpc.v1.ResolvePinRequest;
import io.sessionlayer.controlplane.grpc.v1.ResolvePinResponse;
import io.sessionlayer.controlplane.otp.OtpService;
import io.sessionlayer.controlplane.pin.AutoPinService;
import io.sessionlayer.controlplane.pin.PinService;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * FR-AUTH-10 over real gRPC with mTLS and Postgres: an OTP or device-flow login
 * mints a pin token, and the first Authorize pins the proven key on ALLOW, with
 * every term taken from the decision.
 */
class AutoPinIT extends AbstractMtlsIT {

	private static final JsonNodeFactory JSON = JsonNodeFactory.instance;
	private static final SecureRandom RANDOM = new SecureRandom();

	private static final String EXPIRED_TOKEN = """
			INSERT INTO runtime.pin_token (id, token_hash, gateway_id, identity, source_address, expires_at)
			VALUES (:id, :h, :gateway, :identity, :source, now() - interval '1 second')""";

	@DynamicPropertySource
	static void generousLoginLimits(DynamicPropertyRegistry registry) {
		registry.add("sessionlayer.auth.otp-verify.max", () -> "1000");
		registry.add("sessionlayer.auth.device-poll.max", () -> "1000");
	}

	@Autowired
	private OtpService otpService;
	@Autowired
	private DeviceFlowService deviceFlowService;
	@Autowired
	private PinService pinService;
	@Autowired
	private PinRepository pinRepository;
	@Autowired
	private NodeRepository nodes;
	@Autowired
	private DpRuleRepository dpRules;
	@Autowired
	private AccessLockRepository accessLocks;
	@Autowired
	private BreakglassCredentialService breakglass;
	@Autowired
	private AutoPinService autoPins;

	private final List<ManagedChannel> channels = new ArrayList<>();
	private final List<UUID> createdLocks = new ArrayList<>();
	private EnrolledGateway gateway;

	@AfterEach
	void cleanUp() {
		createdLocks.forEach(id -> accessLocks.deleteById(id).block());
		channels.forEach(AbstractMtlsIT::shutdown);
		channels.clear();
	}

	@Test
	void anOtpLoginPinsTheProvenKeyWithTheDecisionsTerms() {
		Login login = login("otp-" + unique(), "10.90.0.7");
		String fingerprint = fingerprint();
		Instant before = Instant.now();

		AuthorizeResponse response = authorize(gateway(), login, fingerprint, login.token());

		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		Pin pin = onlyPin(fingerprint);
		assertThat(pin.identity()).isEqualTo(login.identity()).isEqualTo(response.getContext().getIdentity());
		assertThat(pin.kind()).isEqualTo(Pin.KIND_AUTO);
		assertThat(pin.sourceCidr()).isEqualTo("10.90.0.7/32");
		assertThat(pin.principals()).containsExactlyElementsOf(response.getContext().getAllowedLoginsList());
		assertThat(pin.expiresAt().getEpochSecond())
				.isLessThanOrEqualTo(response.getContext().getGrantExpiryEpochSeconds());
		assertThat(pin.expiresAt()).isBefore(before.plus(Duration.ofHours(1)).plusSeconds(5));
		assertThat(latestPinCreate(login.identity())).isEqualTo("success|auto|" + gateway().gatewayId());

		assertThat(resolvePin(fingerprint, "10.90.0.7").getIdentity().getIdentity()).isEqualTo(login.identity());
		assertThat(resolvePin(fingerprint, "10.90.0.8").getIdentity().getResolved()).isFalse();
	}

	@Test
	void aDeviceFlowLoginPinsTheKeyToTheAddressTheFlowBeganFrom() {
		String identity = "device-" + unique();
		Node node = seedNode(identity);
		DeviceFlowService.Begun begun = deviceFlowService.begin("2001:db8:41:7::9", "test-binding").block();
		deviceFlowService.approve(begun.deviceFlowId(), identity, "198.51.100.5").block();
		PollDeviceFlowResponse polled = outer(gateway())
				.pollDeviceFlow(PollDeviceFlowRequest.newBuilder().setDeviceCode(begun.deviceCode()).build());
		assertThat(polled.getStatus()).isEqualTo(DeviceFlowStatus.DEVICE_FLOW_STATUS_APPROVED);
		assertThat(polled.getPinToken()).isNotBlank();
		Login login = new Login(identity, node, "2001:db8:41:7::9", polled.getPinToken());
		String fingerprint = fingerprint();

		assertThat(authorize(gateway(), login, fingerprint, login.token()).getDecision())
				.isEqualTo(Decision.DECISION_ALLOW);

		Pin pin = onlyPin(fingerprint);
		assertThat(pin.sourceCidr()).isEqualTo("2001:db8:41:7:0:0:0:0/64");
		assertThat(pin.kind()).isEqualTo(Pin.KIND_AUTO);
		assertThat(resolvePin(fingerprint, "2001:db8:41:7::1").getIdentity().getIdentity()).isEqualTo(identity);
		assertThat(resolvePin(fingerprint, "2001:db8:41:8::1").getIdentity().getResolved()).isFalse();
	}

	// One login, at most one pin request: only the first APPROVED poll of a flow
	// carries a token, as a single-use OTP gives one.
	@Test
	void aDeviceFlowIssuesOnePinTokenAndLaterPollsNone() {
		DeviceFlowService.Begun begun = approvedFlow("once-" + unique(), "10.90.15.7");

		PollDeviceFlowResponse first = poll(begun);
		PollDeviceFlowResponse second = poll(begun);

		assertThat(first.getStatus()).isEqualTo(second.getStatus())
				.isEqualTo(DeviceFlowStatus.DEVICE_FLOW_STATUS_APPROVED);
		assertThat(second.getIdentity().getResolved()).isTrue();
		assertThat(first.getPinToken()).isNotBlank();
		assertThat(second.getPinToken()).isEmpty();
	}

	@Test
	void racingPollsOfOneFlowGetOnePinTokenBetweenThem() throws Exception {
		DeviceFlowService.Begun begun = approvedFlow("race-" + unique(), "10.90.16.7");
		int polls = 8;
		ExecutorService pool = Executors.newFixedThreadPool(polls);
		try {
			CountDownLatch start = new CountDownLatch(1);
			List<Future<PollDeviceFlowResponse>> responses = new ArrayList<>();
			for (int i = 0; i < polls; i++) {
				OuterLegAuthGrpc.OuterLegAuthBlockingStub stub = outer(gateway());
				responses.add(pool.submit(() -> {
					start.await();
					return stub.pollDeviceFlow(
							PollDeviceFlowRequest.newBuilder().setDeviceCode(begun.deviceCode()).build());
				}));
			}
			start.countDown();
			List<String> tokens = new ArrayList<>();
			for (Future<PollDeviceFlowResponse> response : responses) {
				PollDeviceFlowResponse polled = response.get(30, TimeUnit.SECONDS);
				assertThat(polled.getStatus()).isEqualTo(DeviceFlowStatus.DEVICE_FLOW_STATUS_APPROVED);
				tokens.add(polled.getPinToken());
			}

			assertThat(tokens).filteredOn(token -> !token.isEmpty()).hasSize(1);
		} finally {
			pool.shutdownNow();
		}
	}

	@Test
	void aReplayedTokenPinsNothingMore() {
		Login login = login("replay-" + unique(), "10.90.1.7");
		String first = fingerprint();
		String second = fingerprint();
		authorize(gateway(), login, first, login.token());

		AuthorizeResponse replay = authorize(gateway(), login, second, login.token());

		assertThat(replay.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(pinsFor(second)).isEmpty();
		assertThat(latestPinCreateReason(login.identity())).isEqualTo("pin_token_unknown");
	}

	@Test
	void aTokenPresentedByAnotherGatewayPinsNothing() {
		Login login = login("other-gw-" + unique(), "10.90.2.7");
		EnrolledGateway other = enroll("gw-autopin-other-" + unique());
		String fingerprint = fingerprint();

		assertThat(authorize(other, login, fingerprint, login.token()).getDecision())
				.isEqualTo(Decision.DECISION_ALLOW);

		assertThat(pinsFor(fingerprint)).isEmpty();
		assertThat(latestPinCreateReason(login.identity())).isEqualTo("pin_token_mismatch");
	}

	@Test
	void aTokenPresentedForAnotherIdentityPinsNothing() {
		Login alice = login("alice-" + unique(), "10.90.3.7");
		Login bob = login("bob-" + unique(), "10.90.3.7");
		String fingerprint = fingerprint();

		assertThat(authorize(gateway(), bob, fingerprint, alice.token()).getDecision())
				.isEqualTo(Decision.DECISION_ALLOW);

		assertThat(pinsFor(fingerprint)).isEmpty();
		assertThat(latestPinCreateReason(bob.identity())).isEqualTo("pin_token_mismatch");
	}

	@Test
	void aTokenPresentedFromAnotherAddressPinsNothing() {
		Login login = login("moved-" + unique(), "10.90.4.7");
		Login elsewhere = new Login(login.identity(), login.node(), "10.90.4.8", login.token());
		String fingerprint = fingerprint();

		assertThat(authorize(gateway(), elsewhere, fingerprint, login.token()).getDecision())
				.isEqualTo(Decision.DECISION_ALLOW);

		assertThat(pinsFor(fingerprint)).isEmpty();
		assertThat(latestPinCreateReason(login.identity())).isEqualTo("pin_token_mismatch");
	}

	// The runtime role may not UPDATE a token, so the login's token is minted again
	// with the same hash and binding and an expiry already past.
	@Test
	void anExpiredTokenPinsNothing() {
		Login login = login("late-" + unique(), "10.90.5.7");
		String hash = SingleUseTokens.hash(login.token());
		db.sql("DELETE FROM runtime.pin_token WHERE token_hash = :h").bind("h", hash).fetch().rowsUpdated().block();
		db.sql(EXPIRED_TOKEN).bind("id", UUID.randomUUID()).bind("h", hash).bind("gateway", gateway().gatewayId())
				.bind("identity", login.identity()).bind("source", login.sourceIp()).fetch().rowsUpdated().block();
		String fingerprint = fingerprint();

		assertThat(authorize(gateway(), login, fingerprint, login.token()).getDecision())
				.isEqualTo(Decision.DECISION_ALLOW);

		assertThat(pinsFor(fingerprint)).isEmpty();
		assertThat(latestPinCreateReason(login.identity())).isEqualTo("pin_token_expired");
	}

	@Test
	void aDenyPinsNothingAndStillConsumesTheToken() {
		Login login = login("denied-" + unique(), "10.90.6.7");
		String fingerprint = fingerprint();

		AuthorizeResponse denied = authorize(gateway(), login, "root", fingerprint, login.token());

		assertThat(denied.getDecision()).isEqualTo(Decision.DECISION_DENY);
		assertThat(pinsFor(fingerprint)).isEmpty();
		assertThat(latestPinCreateReason(login.identity())).isEqualTo("decision_denied");
		assertThat(tokenRows(login.token())).isZero();
	}

	@Test
	void aMalformedFingerprintPinsNothing() {
		for (String malformed : List.of("SHA256:short", "MD5:" + fingerprint().substring(7), fingerprint() + "=",
				"SHA256:" + "A".repeat(42) + "B")) {
			Login login = login("malformed-" + unique(), "10.90.7.7");

			assertThat(authorize(gateway(), login, malformed, login.token()).getDecision())
					.isEqualTo(Decision.DECISION_ALLOW);

			assertThat(pinsFor(malformed)).isEmpty();
			assertThat(latestPinCreateReason(login.identity())).isEqualTo("fingerprint_malformed");
		}
	}

	@Test
	void aLaterLoginReissuesTheSameAutoPin() {
		Login first = login("again-" + unique(), "10.90.8.7");
		String fingerprint = fingerprint();
		authorize(gateway(), first, fingerprint, first.token());
		Pin original = onlyPin(fingerprint);

		Login second = loginAs(first.identity(), first.node(), "10.90.8.9");
		authorize(gateway(), second, fingerprint, second.token());

		Pin reissued = onlyPin(fingerprint);
		assertThat(reissued.id()).isEqualTo(original.id());
		assertThat(reissued.revokedAt()).isNull();
		assertThat(reissued.sourceCidr()).isEqualTo("10.90.8.9/32");
		assertThat(reissued.kind()).isEqualTo(Pin.KIND_AUTO);
		assertThat(reissued.expiresAt()).isAfterOrEqualTo(original.expiresAt());
		assertThat(latestPinCreateDetail(first.identity(), "reissued")).isEqualTo("true");
	}

	// A revoke is final. After a bulk revoke (revokeForIdentity, which back-channel
	// logout and DELETE /v1/pins?identity= use), the next login pins the key as a
	// new row and the revoked one stays exactly as it was.
	@Test
	void aBulkRevokedAutoPinIsNeverRevivedByALaterLogin() {
		Login first = login("bulk-revoked-" + unique(), "10.90.20.7");
		String fingerprint = fingerprint();
		authorize(gateway(), first, fingerprint, first.token());
		UUID revokedId = onlyPin(fingerprint).id();
		assertThat(pinService.revokeForIdentity(first.identity(), "test-admin", "offboarding").block()).isEqualTo(1L);
		Instant revokedAt = pinRepository.findById(revokedId).block().revokedAt();

		Login second = loginAs(first.identity(), first.node(), "10.90.20.7");
		assertThat(authorize(gateway(), second, fingerprint, second.token()).getDecision())
				.isEqualTo(Decision.DECISION_ALLOW);

		assertANewPinBesideTheRevokedOne(fingerprint, revokedId, revokedAt, first.identity(), "10.90.20.7");
	}

	// The same after one pin is revoked by id (what DELETE /v1/pins/{id} calls).
	@Test
	void aPinRevokedByIdIsNeverRevivedByALaterLogin() {
		Login first = login("id-revoked-" + unique(), "10.90.21.7");
		String fingerprint = fingerprint();
		authorize(gateway(), first, fingerprint, first.token());
		UUID revokedId = onlyPin(fingerprint).id();
		pinService.revoke(revokedId, "test-admin", "admin_revocation").block();
		Instant revokedAt = pinRepository.findById(revokedId).block().revokedAt();

		Login second = loginAs(first.identity(), first.node(), "10.90.21.7");
		assertThat(authorize(gateway(), second, fingerprint, second.token()).getDecision())
				.isEqualTo(Decision.DECISION_ALLOW);

		assertANewPinBesideTheRevokedOne(fingerprint, revokedId, revokedAt, first.identity(), "10.90.21.7");
	}

	private void assertANewPinBesideTheRevokedOne(String fingerprint, UUID revokedId, Instant revokedAt,
			String identity, String sourceIp) {
		List<Pin> rows = pinsFor(fingerprint);
		assertThat(rows).hasSize(2);
		Pin old = rows.stream().filter(row -> row.id().equals(revokedId)).findFirst().orElseThrow();
		Pin fresh = rows.stream().filter(row -> !row.id().equals(revokedId)).findFirst().orElseThrow();
		assertThat(old.revokedAt()).isEqualTo(revokedAt);
		assertThat(fresh.revokedAt()).isNull();
		assertThat(fresh.kind()).isEqualTo(Pin.KIND_AUTO);
		assertThat(latestPinCreateDetail(identity, "reissued")).isEqualTo("false");
		assertThat(pinRepository.findActiveByFingerprintForSource(fingerprint, sourceIp).collectList().block())
				.extracting(Pin::id).containsExactly(fresh.id());
		assertThat(resolvePin(fingerprint, sourceIp).getIdentity().getIdentity()).isEqualTo(identity);
	}

	// Guard 1: an admin pin is never replaced, reissued or re-termed by a login.
	@Test
	void anAdminPinForTheSameKeyIsLeftExactlyAsItIs() {
		Login login = login("admin-pinned-" + unique(), "10.90.9.7");
		String fingerprint = fingerprint();
		pinService.create(fingerprint, login.identity(), "10.0.0.0/8", List.of("deploy", "ops"), 120, "admin").block();
		// As stored: the database keeps microseconds.
		Pin admin = onlyPin(fingerprint);

		assertThat(authorize(gateway(), login, fingerprint, login.token()).getDecision())
				.isEqualTo(Decision.DECISION_ALLOW);

		Pin after = onlyPin(fingerprint);
		assertThat(after.kind()).isEqualTo(Pin.KIND_ADMIN);
		assertThat(after.sourceCidr()).isEqualTo(admin.sourceCidr());
		assertThat(after.principals()).isEqualTo(admin.principals());
		assertThat(after.expiresAt()).isEqualTo(admin.expiresAt());
		assertThat(after.version()).isEqualTo(admin.version());
		assertThat(latestPinCreateReason(login.identity())).isEqualTo("admin_pin_exists");
	}

	// Guard 2: a key with a live pin under any other identity is not pinned, from
	// any address - so no auto pin can make a key name two principals.
	@Test
	void aKeyPinnedToAnotherIdentityIsNotPinnedAndTheDecisionStands() {
		Login login = login("second-owner-" + unique(), "10.90.10.7");
		String fingerprint = fingerprint();
		pinService.create(fingerprint, "first-owner-" + unique(), "192.0.2.0/24", List.of("deploy"), 600, "admin")
				.block();

		AuthorizeResponse response = authorize(gateway(), login, fingerprint, login.token());

		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(pinsFor(fingerprint)).extracting(Pin::identity).doesNotContain(login.identity());
		assertThat(latestPinCreateReason(login.identity())).isEqualTo("fingerprint_pinned_to_other_identity");
	}

	// A key once pinned to someone else is never auto-pinned to another identity,
	// even after that pin is revoked: a host holding bob's forwarded agent proves
	// his key and finishes its own OTP. An admin may still pin it deliberately.
	@Test
	void aKeyOncePinnedToAnotherIdentityIsNotAutoPinnedAfterThatPinIsRevoked() {
		Login alice = login("alice-" + unique(), "10.90.24.7");
		String fingerprint = fingerprint();
		Pin bobs = pinService.create(fingerprint, "bob-" + unique(), null, List.of("deploy"), 600, "admin").block();
		pinService.revoke(bobs.id(), "test-admin", "offboarding").block();

		AuthorizeResponse response = authorize(gateway(), alice, fingerprint, alice.token());

		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(pinsFor(fingerprint)).extracting(Pin::identity).doesNotContain(alice.identity());
		assertThat(latestPinCreate(alice.identity())).isEqualTo("denied|auto|" + gateway().gatewayId());
		assertThat(latestPinCreateReason(alice.identity())).isEqualTo("fingerprint_was_pinned_to_other_identity");

		Pin admin = pinService.create(fingerprint, alice.identity(), null, List.of("deploy"), 600, "admin").block();
		assertThat(admin.kind()).isEqualTo(Pin.KIND_ADMIN);
		assertThat(admin.identity()).isEqualTo(alice.identity());
	}

	@Test
	void aKeyOncePinnedToAnotherIdentityIsNotAutoPinnedAfterThatPinExpires() {
		Login alice = login("alice-" + unique(), "10.90.25.7");
		String fingerprint = fingerprint();
		String bob = "bob-" + unique();
		Instant aMinuteAgo = Instant.now().minusSeconds(60);
		pinRepository.save(Pin.create(fingerprint, bob, null, List.of("deploy"), aMinuteAgo, Pin.KIND_AUTO)).block();

		AuthorizeResponse response = authorize(gateway(), alice, fingerprint, alice.token());

		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(pinsFor(fingerprint)).extracting(Pin::identity).doesNotContain(alice.identity());
		assertThat(latestPinCreateReason(alice.identity())).isEqualTo("fingerprint_was_pinned_to_other_identity");
	}

	// Guards 4 and 5: the token is bound to the identity as the decision names it,
	// stored as a hash only, lives at most 60 s, and never reaches a log line.
	@Test
	void theTokenIsStoredAsAHashForAMinuteAndNeverLogged() {
		Logger root = (Logger) LoggerFactory.getLogger(org.slf4j.Logger.ROOT_LOGGER_NAME);
		ListAppender<ILoggingEvent> logs = new ListAppender<>();
		logs.start();
		root.addAppender(logs);
		try {
			Login login = login("secret-" + unique(), "10.90.11.7");
			var row = db.sql("SELECT identity, expires_at FROM runtime.pin_token WHERE token_hash = :h")
					.bind("h", SingleUseTokens.hash(login.token()))
					.map(r -> new Object[]{r.get("identity", String.class), r.get("expires_at", Instant.class)}).one()
					.block();
			assertThat(row).isNotNull();
			assertThat(row[0]).isEqualTo(login.identity());
			assertThat((Instant) row[1]).isBefore(Instant.now().plusSeconds(61));
			Long holdsRaw = db.sql("SELECT count(*) FROM runtime.pin_token WHERE token_hash = :raw OR identity = :raw")
					.bind("raw", login.token()).map(r -> r.get(0, Long.class)).one().block();
			assertThat(holdsRaw).isZero();

			authorize(gateway(), login, fingerprint(), login.token());

			assertThat(logs.list).noneMatch(event -> event.getFormattedMessage().contains(login.token()));
		} finally {
			root.detachAppender(logs);
		}
	}

	// A break-glass key needs user verification; pinned, it would need none. The
	// Gateway offers touch-only security keys for auto-pin and cannot tell a
	// break-glass credential by its flags, so this refusal is the only guard. The
	// login still completes and its token is spent: only the pin is refused.
	@Test
	void aBreakglassKeyIsNotPinnedAndTheDecisionStands() {
		Login login = login("bg-auto-" + unique(), "10.90.18.7");
		byte[] key = skBlob();
		String fingerprint = openSshFingerprint(key);
		breakglass.register(key, login.identity(), List.of("root"), null, null, "admin").block();

		AuthorizeResponse response = authorize(gateway(), login, fingerprint, login.token());

		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(pinsFor(fingerprint)).isEmpty();
		assertThat(latestPinCreate(login.identity())).isEqualTo("denied|auto|" + gateway().gatewayId());
		assertThat(latestPinCreateReason(login.identity())).isEqualTo("fingerprint_is_breakglass_credential");
		assertThat(tokenRows(login.token())).isZero();
	}

	// Guard 4 with W-132: the token is bound to, and the pin stored under, the
	// spelling Authorize canonicalizes to, whatever case the Gateway sent.
	@Test
	void theTokenAndThePinCarryTheCanonicalIdentity() {
		String typed = "Mixed.Case-" + unique() + "@Corp.Example";
		String canonical = typed.toLowerCase(Locale.ROOT);
		Login login = login(typed, "10.90.17.7");
		String bound = db.sql("SELECT identity FROM runtime.pin_token WHERE token_hash = :h")
				.bind("h", SingleUseTokens.hash(login.token())).map(row -> row.get(0, String.class)).one().block();
		String fingerprint = fingerprint();

		AuthorizeResponse response = authorize(gateway(), login, fingerprint, login.token());

		assertThat(bound).isEqualTo(canonical);
		assertThat(response.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(response.getContext().getIdentity()).isEqualTo(canonical);
		assertThat(onlyPin(fingerprint).identity()).isEqualTo(canonical);
	}

	// Bulk revocation and back-channel logout find pins by the canonical identity,
	// so an auto pin made from a mixed-case login answers to any case of the email.
	// DELETE /v1/pins?identity= (W-38) revokes through revokeForIdentity too.
	@Test
	void anAutoPinIsRevokedByAnyCaseOfItsEmail() {
		String typed = "Revoke.Me-" + unique() + "@Corp.Example";
		Login login = login(typed, "10.90.19.7");
		String fingerprint = fingerprint();
		authorize(gateway(), login, fingerprint, login.token());
		assertThat(onlyPin(fingerprint).active(Instant.now())).isTrue();

		Long revoked = pinService.revokeForIdentity(typed.toUpperCase(Locale.ROOT), "test-admin", "offboarding")
				.block();

		assertThat(revoked).isEqualTo(1L);
		assertThat(onlyPin(fingerprint).revokedAt()).isNotNull();
		assertThat(resolvePin(fingerprint, "10.90.19.7").getIdentity().getResolved()).isFalse();
	}

	// A spelling Authorize refuses (KELVIN SIGN for K) is audited as presented,
	// never folded into the person it imitates, and never pinned, even with that
	// person's live token.
	@Test
	void aRefusedLookAlikeSpellingIsAuditedAsPresentedAndNeverPinned() {
		String tag = unique();
		String victim = "kate-" + tag + "@corp.example";
		String lookAlike = "\u212Aate-" + tag + "@corp.example";
		Login login = login(victim, "10.90.22.7");
		Login imitation = new Login(lookAlike, login.node(), login.sourceIp(), login.token());
		String fingerprint = fingerprint();

		assertThat(authorize(gateway(), imitation, fingerprint, login.token()).getDecision())
				.isEqualTo(Decision.DECISION_DENY);

		assertThat(pinsFor(fingerprint)).isEmpty();
		assertThat(latestPinCreate(lookAlike)).isEqualTo("denied|auto|" + gateway().gatewayId());
		assertThat(latestPinCreateReason(lookAlike)).isEqualTo(IdentityMatching.NOT_ACCEPTED);
		assertThat(pinCreateRows(victim)).isZero();
		assertThat(tokenRows(login.token())).isZero();
	}

	@Test
	void noPinTokenIsMintedForARefusedSpelling() {
		String lookAlike = "\u212Aate-" + unique() + "@corp.example";

		assertThat(autoPins.mint(gateway().gatewayId(), lookAlike, "10.90.23.7").block()).isNull();
	}

	// A connection that authenticated by a pin or a certificate has no token, so a
	// fingerprint alone pins nothing.
	@Test
	void aFingerprintWithoutATokenPinsNothing() {
		Login login = login("pin-session-" + unique(), "10.90.12.7");
		String fingerprint = fingerprint();

		assertThat(authorize(gateway(), login, fingerprint, "").getDecision()).isEqualTo(Decision.DECISION_ALLOW);

		assertThat(pinsFor(fingerprint)).isEmpty();
		assertThat(latestPinCreateReason(login.identity())).isEqualTo("pin_token_missing");
	}

	// The pin step never changes the decision: the same request with and without it
	// gets the same answer and the same terms.
	@Test
	void theDecisionIsTheSameWithAndWithoutThePinStep() {
		Login withPin = login("same-" + unique(), "10.90.13.7");
		Login without = loginAs(withPin.identity(), withPin.node(), "10.90.13.7");

		AuthorizeResponse pinned = authorize(gateway(), withPin, fingerprint(), withPin.token());
		AuthorizeResponse plain = authorize(gateway(), without, "", "");

		assertThat(pinned.getDecision()).isEqualTo(plain.getDecision()).isEqualTo(Decision.DECISION_ALLOW);
		assertThat(pinned.getContext().getAllowedLoginsList()).isEqualTo(plain.getContext().getAllowedLoginsList());
		assertThat(pinned.getContext().getCapabilitiesList()).isEqualTo(plain.getContext().getCapabilitiesList());
		assertThat(pinned.getContext().getIdentity()).isEqualTo(plain.getContext().getIdentity());
	}

	// FR-AUTH-11: a Lock denies a pinned key without deleting the pin.
	@Test
	void aLockedIdentitysPinnedKeyIsDeniedAndThePinKept() {
		Login login = login("locked-" + unique(), "10.90.14.7");
		String fingerprint = fingerprint();
		authorize(gateway(), login, fingerprint, login.token());
		createdLocks.add(accessLocks.save(AccessLock.create(JSON.objectNode().put("identity", login.identity()),
				"strict", null, null, "incident", "test-admin")).block().id());

		ResolvePinResponse resolved = resolvePin(fingerprint, "10.90.14.7");
		assertThat(resolved.getIdentity().getIdentity()).isEqualTo(login.identity());
		Login pinSession = new Login(resolved.getIdentity().getIdentity(), login.node(), "10.90.14.7", "");

		assertThat(authorize(gateway(), pinSession, "", "").getDecision()).isEqualTo(Decision.DECISION_DENY);
		assertThat(onlyPin(fingerprint).active(Instant.now())).isTrue();
	}

	private record Login(String identity, Node node, String sourceIp, String token) {
	}

	private Login login(String identity, String sourceIp) {
		return loginAs(identity, seedNode(identity), sourceIp);
	}

	private Login loginAs(String identity, Node node, String sourceIp) {
		String otp = otpService
				.issue(identity, List.of("deploy"), sourceIp + (sourceIp.contains(":") ? "/128" : "/32"), 120, "test")
				.block().otp();
		ResolveOtpResponse resolved = outer(gateway())
				.resolveOtp(ResolveOtpRequest.newBuilder().setOtp(otp).setSourceIp(sourceIp).build());
		assertThat(resolved.getIdentity().getResolved()).isTrue();
		assertThat(resolved.getPinToken()).isNotBlank();
		return new Login(identity, node, sourceIp, resolved.getPinToken());
	}

	private DeviceFlowService.Begun approvedFlow(String identity, String sshSourceIp) {
		DeviceFlowService.Begun begun = deviceFlowService.begin(sshSourceIp, "test-binding").block();
		deviceFlowService.approve(begun.deviceFlowId(), identity, sshSourceIp).block();
		return begun;
	}

	private PollDeviceFlowResponse poll(DeviceFlowService.Begun begun) {
		return outer(gateway())
				.pollDeviceFlow(PollDeviceFlowRequest.newBuilder().setDeviceCode(begun.deviceCode()).build());
	}

	private Node seedNode(String identity) {
		ObjectNode labels = JSON.objectNode().put("env", "autopin");
		Node node = nodes.save(Node.create("node-" + unique(), null, labels, "agent", "active", null)).block();
		ObjectNode identitySelector = JSON.objectNode();
		identitySelector.set("identities", JSON.arrayNode().add(identity));
		ObjectNode labelSelector = JSON.objectNode();
		labelSelector.set("env", JSON.objectNode().put("op", "eq").put("value", "autopin"));
		dpRules.save(DpRule.create("rule-" + unique(), identitySelector, labelSelector, null, List.of("deploy"), 3600,
				List.of("shell"), "allow", "api")).block();
		return node;
	}

	private AuthorizeResponse authorize(EnrolledGateway caller, Login login, String fingerprint, String token) {
		return authorize(caller, login, "deploy", fingerprint, token);
	}

	private AuthorizeResponse authorize(EnrolledGateway caller, Login login, String principal, String fingerprint,
			String token) {
		AuthorizeRequest request = AuthorizeRequest.newBuilder().setIdentity(login.identity())
				.setNodeId(login.node().id().toString()).setRequestedPrincipal(principal).setSourceIp(login.sourceIp())
				.setSessionId(UUID.randomUUID().toString()).setPinPublicKeyFingerprint(fingerprint).setPinToken(token)
				.build();
		return AuthorizationGrpc.newBlockingStub(channel(caller)).authorize(request);
	}

	private ResolvePinResponse resolvePin(String fingerprint, String sourceIp) {
		return outer(gateway()).resolvePin(
				ResolvePinRequest.newBuilder().setPublicKeyFingerprint(fingerprint).setSourceIp(sourceIp).build());
	}

	private OuterLegAuthGrpc.OuterLegAuthBlockingStub outer(EnrolledGateway caller) {
		return OuterLegAuthGrpc.newBlockingStub(channel(caller));
	}

	private ManagedChannel channel(EnrolledGateway caller) {
		SslContext ssl = MtlsTestSupport.clientSslContext(caCertificate(), caller.certificate(),
				caller.keyPair().getPrivate());
		ManagedChannel channel = MtlsTestSupport.channel(grpcPort(), ssl);
		channels.add(channel);
		return channel;
	}

	private EnrolledGateway gateway() {
		if (gateway == null) {
			gateway = enroll("gw-autopin-" + unique());
		}
		return gateway;
	}

	private List<Pin> pinsFor(String fingerprint) {
		return pinRepository.findByFingerprint(fingerprint).collectList().block();
	}

	private Pin onlyPin(String fingerprint) {
		List<Pin> pins = pinsFor(fingerprint);
		assertThat(pins).hasSize(1);
		return pins.get(0);
	}

	private long tokenRows(String token) {
		return db.sql("SELECT count(*) FROM runtime.pin_token WHERE token_hash = :h")
				.bind("h", SingleUseTokens.hash(token)).map(r -> r.get(0, Long.class)).one().block();
	}

	private String latestPinCreate(String identity) {
		return db
				.sql("SELECT outcome || '|' || (detail->>'origin') || '|' || actor FROM runtime.audit_event "
						+ "WHERE action = 'pin.create' AND subject = :identity ORDER BY seq DESC LIMIT 1")
				.bind("identity", identity).map(r -> r.get(0, String.class)).one().block();
	}

	private String latestPinCreateDetail(String identity, String key) {
		return db
				.sql("SELECT detail->>:key FROM runtime.audit_event "
						+ "WHERE action = 'pin.create' AND subject = :identity ORDER BY seq DESC LIMIT 1")
				.bind("key", key).bind("identity", identity).map(r -> r.get(0, String.class)).one().block();
	}

	private long pinCreateRows(String identity) {
		return db.sql("SELECT count(*) FROM runtime.audit_event WHERE action = 'pin.create' AND subject = :identity")
				.bind("identity", identity).map(r -> r.get(0, Long.class)).one().block();
	}

	private String latestPinCreateReason(String identity) {
		return db
				.sql("SELECT detail->>'reason' FROM runtime.audit_event "
						+ "WHERE action = 'pin.create' AND subject = :identity ORDER BY seq DESC LIMIT 1")
				.bind("identity", identity).map(r -> r.get(0, String.class)).one().block();
	}

	// A distinct security key per call: break-glass fingerprints are unique.
	private static byte[] skBlob() {
		byte[] q = new byte[65];
		RANDOM.nextBytes(q);
		q[0] = 0x04;
		return new SshWriter().writeString("sk-ecdsa-sha2-nistp256@openssh.com").writeString("nistp256").writeString(q)
				.writeString("ssh:").toByteArray();
	}

	private static String fingerprint() {
		byte[] digest = new byte[32];
		RANDOM.nextBytes(digest);
		return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(digest);
	}

	// OpenSSH's SHA256 fingerprint of a public key blob: the form the break-glass
	// store keys on and a pin request carries.
	private static String openSshFingerprint(byte[] blob) {
		try {
			return "SHA256:" + Base64.getEncoder().withoutPadding()
					.encodeToString(MessageDigest.getInstance("SHA-256").digest(blob));
		} catch (NoSuchAlgorithmException impossible) {
			throw new IllegalStateException(impossible);
		}
	}

	private static String unique() {
		return UUID.randomUUID().toString().substring(0, 8);
	}
}
