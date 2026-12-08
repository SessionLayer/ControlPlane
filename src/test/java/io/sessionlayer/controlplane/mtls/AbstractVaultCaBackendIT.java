package io.sessionlayer.controlplane.mtls;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import com.google.protobuf.ByteString;
import io.grpc.ManagedChannel;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.netty.handler.ssl.SslContext;
import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.CaPublicKeyService;
import io.sessionlayer.controlplane.ca.CaRotationService;
import io.sessionlayer.controlplane.ca.CaSignerService;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.configapi.CaConfigService;
import io.sessionlayer.controlplane.configapi.CaRotationStepService;
import io.sessionlayer.controlplane.data.config.CaConfig;
import io.sessionlayer.controlplane.data.config.CaConfigRepository;
import io.sessionlayer.controlplane.data.config.DpRule;
import io.sessionlayer.controlplane.data.config.DpRuleRepository;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterial;
import io.sessionlayer.controlplane.data.runtime.CaKeyMaterialRepository;
import io.sessionlayer.controlplane.data.runtime.Node;
import io.sessionlayer.controlplane.data.runtime.NodeRepository;
import io.sessionlayer.controlplane.grpc.v1.AuthorizationGrpc;
import io.sessionlayer.controlplane.grpc.v1.AuthorizePurpose;
import io.sessionlayer.controlplane.grpc.v1.AuthorizeRequest;
import io.sessionlayer.controlplane.grpc.v1.DecisionContext;
import io.sessionlayer.controlplane.grpc.v1.HostCertSigningGrpc;
import io.sessionlayer.controlplane.grpc.v1.OuterLegAuthGrpc;
import io.sessionlayer.controlplane.grpc.v1.ResolveUserCertRequest;
import io.sessionlayer.controlplane.grpc.v1.ResolvedIdentity;
import io.sessionlayer.controlplane.grpc.v1.SignGatewayHostCertificateRequest;
import io.sessionlayer.controlplane.grpc.v1.SignGatewayHostCertificateResponse;
import io.sessionlayer.controlplane.grpc.v1.SignSessionCertificateResponse;
import io.sessionlayer.controlplane.support.RecordingVaultProxy;
import io.sessionlayer.controlplane.support.VaultDevServer;
import io.sessionlayer.controlplane.testnode.TestSshNode;
import io.sessionlayer.controlplane.web.ApiProblemException;
import io.sessionlayer.controlplane.web.ApiProblemType;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.interfaces.ECPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.testcontainers.containers.GenericContainer;
import tools.jackson.databind.node.JsonNodeFactory;
import tools.jackson.databind.node.ObjectNode;

/**
 * The {@code vault} CA backend end to end, against a real SSH secrets engine:
 * adoption of an operator-owned mount and role, inner-leg certificates signed
 * by it with the FR-CA-5 profile as {@code ssh-keygen -L} reads it and a real
 * {@code sshd} accepting them, the Vault-backed user-facing CA resolving a user
 * certificate the user obtained from Vault, Vault-backed host certificates,
 * rotation, and failing closed when Vault is sealed, unreachable, hung,
 * misconfigured, or has had its key changed underneath the CA.
 *
 * <p>
 * Run once per server ({@link HashiCorpVaultCaBackendIT},
 * {@link OpenBaoCaBackendIT}). The Control Plane reaches the server through
 * {@link RecordingVaultProxy} over HTTPS with a configured CA bundle, logs in
 * with an AppRole limited to the documented policy, and every request it makes
 * is checked after each test: reads and {@code sign} only, never {@code issue}.
 *
 * <p>
 * Every test, and the clean-up after it, is bounded: a call into Vault, the
 * Control Plane or a container that never returns fails that test with the
 * stuck thread's stack (and, through {@code junit-platform.properties}, a dump
 * of every thread) instead of holding the integration-test run until CI cancels
 * it. Each runs on a thread of its own, so even a call that ignores
 * interruption cannot outlast the bound. The longest legitimate test builds the
 * sshd test node's image on a cold Docker cache, well inside three minutes. A
 * class-level bound does not reach lifecycle methods, so the clean-up carries
 * its own.
 */
@Timeout(value = 3, unit = TimeUnit.MINUTES, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
abstract class AbstractVaultCaBackendIT extends AbstractMtlsIT {

	private static final String ACTOR = "svc-vault-it";
	private static final Duration VAULT_TIMEOUT = Duration.ofSeconds(3);
	private static final List<Pattern> DOCUMENTED_CALLS = List.of(Pattern.compile("POST /v1/auth/approle/login"),
			Pattern.compile("GET /v1/[^/]+/config/ca"), Pattern.compile("GET /v1/[^/]+/roles/[^/]+"),
			Pattern.compile("GET /v1/[^/]+/issuer/[^/]+"), Pattern.compile("POST /v1/[^/]+/sign/[^/]+"));

	@Autowired
	private CaConfigService caConfigService;
	@Autowired
	private CaRotationStepService rotationSteps;
	@Autowired
	private CaConfigRepository caConfigs;
	@Autowired
	private CaKeyMaterialRepository caKeyMaterials;
	@Autowired
	private CaRotationService caRotation;
	@Autowired
	private CaSignerService caSigner;
	@Autowired
	private CaPublicKeyService caPublicKeys;
	@Autowired
	private NodeRepository nodes;
	@Autowired
	private DpRuleRepository dpRules;

	private boolean sealed;

	protected CaConfigService caConfigService() {
		return caConfigService;
	}

	protected CaConfigRepository caConfigs() {
		return caConfigs;
	}

	protected CaRotationService caRotation() {
		return caRotation;
	}

	protected abstract VaultDevServer vault();

	protected abstract RecordingVaultProxy proxy();

	static void vaultProperties(DynamicPropertyRegistry registry, VaultDevServer vault, RecordingVaultProxy proxy) {
		Path secretIdFile = vault.appRoleSecretIdFile();
		registry.add("sessionlayer.ca.vault.enabled", () -> "true");
		registry.add("sessionlayer.ca.vault.address", proxy::address);
		registry.add("sessionlayer.ca.vault.tls.ca-file", () -> proxy.caFile().toString());
		registry.add("sessionlayer.ca.vault.timeout", VAULT_TIMEOUT::toString);
		registry.add("sessionlayer.ca.vault.auth.method", () -> "approle");
		registry.add("sessionlayer.ca.vault.auth.approle.role-id", vault::appRoleId);
		registry.add("sessionlayer.ca.vault.auth.approle.secret-id-file", secretIdFile::toString);
		// Only userpass logins name a person here; the capture is the user name.
		registry.add("sessionlayer.ca.vault.user-cert.key-id-pattern", () -> "^userpass-(.+)$");
	}

	static Path tempDirectory() {
		try {
			Path directory = Files.createTempDirectory("vault-it-");
			directory.toFile().deleteOnExit();
			return directory;
		} catch (java.io.IOException e) {
			throw new IllegalStateException(e);
		}
	}

	/**
	 * Every CA this class moved onto Vault goes back to a local key, and old keys
	 * drain out of trust: the Postgres container is shared with every other mTLS
	 * integration test, none of which configures Vault.
	 */
	@AfterEach
	@Timeout(value = 3, unit = TimeUnit.MINUTES, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
	void restoreLocalCasAndCheckEveryVaultCall() {
		proxy().mode(RecordingVaultProxy.Mode.FORWARD);
		if (sealed) {
			vault().unseal();
			sealed = false;
		}
		for (String kind : List.of("user", "session", "host")) {
			CaConfig pending = caConfigs.findByCaKindAndRotationState(kind, "incoming").block();
			if (pending != null) {
				caConfigService.delete(pending.id(), ACTOR).block();
			}
			CaConfig active = caConfigs.findByCaKindAndRotationState(kind, "active").block();
			if (active != null && !"local".equals(active.backend())) {
				rotateAndPromote(active, "local", "local:restore-" + UUID.randomUUID());
			}
			drainOutgoing(kind);
		}
		for (RecordingVaultProxy.Call call : proxy().calls()) {
			String line = call.method() + " " + call.path();
			assertThat(line).as("only documented reads and sign are called").doesNotContain("/issue/").matches(
					candidate -> DOCUMENTED_CALLS.stream().anyMatch(p -> p.matcher(candidate).matches()),
					"a documented Vault call");
		}
	}

	protected String sessionMount() {
		String mount = vault().mountSshCa("ssh-session", "ec", 256);
		vault().writeRole(mount, "session", vault().sessionRole());
		return mount;
	}

	protected CaConfig adopt(String kind, String keyReference) {
		CaConfig active = caConfigs.findByCaKindAndRotationState(kind, "active").block();
		return rotateAndPromote(active, "vault", keyReference);
	}

	/**
	 * Retires every outgoing CA of the kind at once, as a drain with force would.
	 */
	private void drainOutgoing(String kind) {
		caConfigs.findByCaKind(kind).filter(ca -> "outgoing".equals(ca.rotationState())).concatMap(caRotation::drain)
				.blockLast();
	}

	/**
	 * Begins a rotation from {@code from} and promotes the incoming CA it stores.
	 */
	private CaConfig rotateAndPromote(CaConfig from, String backend, String keyReference) {
		CaConfig incoming = caConfigService.rotate(from.id(), ACTOR, backend, keyReference, "ecdsa-p256").block();
		return rotationSteps.promote(incoming.id(), ACTOR).block();
	}

	protected ApiProblemException adoptionRefused(String kind, String keyReference, String algorithm) {
		CaConfig before = caConfigs.findByCaKindAndRotationState(kind, "active").block();
		long rows = caConfigs.count().block();
		ApiProblemException problem = catchThrowableOfType(ApiProblemException.class,
				() -> caConfigService.rotate(before.id(), ACTOR, "vault", keyReference, algorithm).block());
		assertThat(problem).as("the adoption must be refused").isNotNull();
		assertThat(caConfigs.count().block()).as("nothing is written").isEqualTo(rows);
		assertThat(caConfigs.findByCaKindAndRotationState(kind, "active").block().id()).isEqualTo(before.id());
		return problem;
	}

	protected static byte[] blobOf(String authorizedKeyLine) {
		return Base64.getDecoder().decode(authorizedKeyLine.trim().split("\\s+")[1]);
	}

	@Test
	void adoptsAnOperatorOwnedMountAndRoleAndTrustsTheMountsCaKey() {
		String mount = sessionMount();
		int callsBefore = proxy().calls().size();

		CaConfig adopted = adopt("session", mount + "/roles/session");

		assertThat(adopted.backend()).isEqualTo("vault");
		assertThat(adopted.keyReference()).isEqualTo(mount + "/roles/session");
		assertThat(adopted.rotationState()).isEqualTo("active");
		CaKeyMaterial material = caKeyMaterials.findByCaConfigId(adopted.id()).block();
		assertThat(material.keyLocation()).isEqualTo(CaKeyMaterial.EXTERNAL);
		assertThat(material.wrappedKey()).isNull();
		byte[] vaultCaKey = blobOf(vault().caPublicKeyLine(mount));
		assertThat(SshEcdsaPublicKeys.encode(SshEcdsaPublicKeys.parse(vaultCaKey), CaKeyType.ECDSA_NISTP256))
				.isEqualTo(vaultCaKey);
		assertThat(material.publicKey()).isEqualTo(SshEcdsaPublicKeys.parse(vaultCaKey).getEncoded());

		// What nodes and the export endpoint trust is the mount's key.
		assertThat(caRotation.trustedCaKeys("session").block())
				.anySatisfy(line -> assertThat(blobOf(line)).isEqualTo(vaultCaKey));
		assertThat(blobOf(caPublicKeys.activePublicKey("session").block().opensshPublicKey())).isEqualTo(vaultCaKey);

		// Verify-only: reads (and at most the Control Plane's own AppRole login),
		// nothing
		// written to Vault and nothing signed.
		assertThat(proxy().calls().subList(callsBefore, proxy().calls().size()))
				.extracting(call -> call.method() + " " + call.path())
				.contains("GET /v1/" + mount + "/roles/session", "GET /v1/" + mount + "/config/ca")
				.allMatch(call -> call.startsWith("GET ") || call.equals("POST /v1/auth/approle/login"));
	}

	@Test
	void innerLegCertificatesCarryExactlyTheFrCa5ProfileAndARealSshdAcceptsThem() throws Exception {
		String mount = sessionMount();
		adopt("session", mount + "/roles/session");
		String vaultCaLine = vault().caPublicKeyLine(mount);
		String vaultCaFingerprint = SshEcdsaPublicKeys.fingerprint(blobOf(vaultCaLine));

		try (GenericContainer<?> node = TestSshNode.start(vaultCaLine)) {
			EnrolledGateway gateway = enroll("gw-vault-" + unique());

			UUID sessionId = UUID.randomUUID();
			byte[] innerKey = TestSshNode.generateInnerKey(node, "/tmp/inner");
			Instant requested = Instant.now();
			SignSessionCertificateResponse signed = signSessionCertificate(gateway,
					signingToken(gateway, sessionId, List.of("shell", "exec")), innerKey, null);
			TestSshNode.installCertificate(node, "/tmp/inner-cert.pub", signed.getCertificateLine());

			Listing listing = Listing.parse(TestSshNode.inspectCertificate(node, "/tmp/inner-cert.pub"));
			assertThat(listing.type()).isEqualTo("ecdsa-sha2-nistp256-cert-v01@openssh.com user certificate");
			assertThat(listing.signingCa()).isEqualTo("ECDSA " + vaultCaFingerprint + " (using ecdsa-sha2-nistp256)");
			assertThat(listing.keyId()).isEqualTo(sessionId + "+deploy");
			assertThat(signed.getKeyId()).isEqualTo(sessionId + "+deploy");
			// 120 s back-dated plus the 5 minute TTL; the TTL is rounded down to whole
			// seconds when sent, so the certificate never outlives the requested window.
			assertThat(Duration.between(listing.validFrom(), listing.validTo())).isBetween(Duration.ofSeconds(419),
					Duration.ofSeconds(420));
			assertThat(Duration.between(listing.validFrom(), requested)).as("valid_after back-dated 120 s")
					.isBetween(Duration.ofSeconds(110), Duration.ofSeconds(150));
			assertThat(listing.validTo().getEpochSecond()).isEqualTo(signed.getValidBeforeEpochSeconds());
			assertThat(listing.validFrom().getEpochSecond()).isEqualTo(signed.getValidAfterEpochSeconds());
			assertThat(listing.principals()).containsExactly("deploy");
			assertThat(listing.criticalOptions()).as("no source-address, no critical option").isEmpty();
			assertThat(listing.extensions()).containsExactly("permit-pty");

			assertThat(TestSshNode.handshake(node, "/tmp/inner", "/tmp/inner-cert.pub", "deploy"))
					.contains("HANDSHAKE_OK");

			// Only the granted extensions: forwarding grants map to exactly their
			// extensions, and a grant with none yields none (the role's empty
			// default_extensions, and the empty map the Control Plane sends).
			byte[] forwardingKey = TestSshNode.generateInnerKey(node, "/tmp/forwarding");
			SignSessionCertificateResponse forwarding = signSessionCertificate(gateway,
					signingToken(gateway, UUID.randomUUID(), List.of("port_forward_local", "x11")), forwardingKey,
					null);
			TestSshNode.installCertificate(node, "/tmp/forwarding-cert.pub", forwarding.getCertificateLine());
			assertThat(Listing.parse(TestSshNode.inspectCertificate(node, "/tmp/forwarding-cert.pub")).extensions())
					.containsExactlyInAnyOrder("permit-port-forwarding", "permit-X11-forwarding");

			byte[] execKey = TestSshNode.generateInnerKey(node, "/tmp/exec");
			SignSessionCertificateResponse exec = signSessionCertificate(gateway,
					signingToken(gateway, UUID.randomUUID(), List.of("exec")), execKey, null);
			TestSshNode.installCertificate(node, "/tmp/exec-cert.pub", exec.getCertificateLine());
			assertThat(Listing.parse(TestSshNode.inspectCertificate(node, "/tmp/exec-cert.pub")).extensions())
					.isEmpty();
		}
	}

	@Test
	void aUserCertificateTheUserObtainedFromAVaultBackedUserCaResolvesAsTheirIdentity() {
		String usersMount = vault().mountSshCa("ssh-users", "ec", 256);
		vault().writeRole(usersMount, "users", vault().userRole(usersMount));
		adopt("user", usersMount + "/roles/users");
		String user = "heidi" + unique();
		String userToken = vault().loginUser(user, usersMount, "users");
		KeyPair userKey = MtlsTestSupport.generateEcKeyPair();
		String userKeyLine = SshEcdsaPublicKeys.toAuthorizedKey((ECPublicKey) userKey.getPublic(),
				CaKeyType.ECDSA_NISTP256, null);

		VaultDevServer.Response issued = vault().signAs(userToken, usersMount, "users", userKeyLine, user, null);
		assertThat(issued.status()).isEqualTo(200);
		byte[] userCert = blobOf(issued.body().path("data").path("signed_key").asString());

		ResolvedIdentity resolved = resolveUserCert(userCert);
		assertThat(resolved.getResolved()).isTrue();
		assertThat(resolved.getIdentity()).as("the capture of ^userpass-(.+)$ over Vault's key id userpass-%s", user)
				.isEqualTo(user);
		assertThat(resolved.getPrincipalsList()).containsExactly(user);

		// The identity is Vault's to assign: a user cannot name another one.
		assertThat(vault().signAs(userToken, usersMount, "users", userKeyLine, user, "admin@corp").status())
				.isEqualTo(400);

		// A certificate from a different Vault CA is not a user certificate.
		String sessionMount = sessionMount();
		adopt("session", sessionMount + "/roles/session");
		byte[] sessionCert = blobOf(signedOnSessionCa(sessionMount));
		assertThat(resolveUserCert(sessionCert).getResolved()).isFalse();
	}

	/**
	 * Every holder of one AppRole signs with the key id {@code approle}, and a
	 * plain token's is {@code token}: neither names a person, and the operator's
	 * pattern admits neither. Vault signs all three certificates; none resolves.
	 */
	@Test
	void vaultSignedCertificatesWhoseKeyIdNamesNoOneDoNotResolve() {
		String usersMount = vault().mountSshCa("ssh-users", "ec", 256);
		ObjectNode role = vault().userRole(usersMount);
		role.put("allowed_users", "*");
		role.put("allowed_users_template", false);
		vault().writeRole(usersMount, "users", role);
		adopt("user", usersMount + "/roles/users");
		long refusedBefore = refusedResolutions();

		for (String token : List.of(vault().appRoleToken(usersMount, "users"),
				vault().appRoleToken(usersMount, "users"), vault().plainToken(usersMount, "users"))) {
			VaultDevServer.Response issued = vault().signAs(token, usersMount, "users",
					SshEcdsaPublicKeys.toAuthorizedKey((ECPublicKey) MtlsTestSupport.generateEcKeyPair().getPublic(),
							CaKeyType.ECDSA_NISTP256, null),
					"deploy", null);
			assertThat(issued.status()).isEqualTo(200);
			byte[] certificate = blobOf(issued.body().path("data").path("signed_key").asString());

			assertThat(resolveUserCert(certificate).getResolved()).as("a key id naming no one").isFalse();
		}
		assertThat(refusedResolutions() - refusedBefore).isEqualTo(3L);
	}

	private long refusedResolutions() {
		return db.sql("SELECT count(*) FROM runtime.audit_event WHERE action = 'usercert.resolve' AND "
				+ "outcome = 'denied' AND detail->>'reason' IN ('vault_key_id_generic', 'vault_key_id_unmapped')")
				.map(row -> row.get(0, Long.class)).one().block();
	}

	/**
	 * A user-facing role that lets the requester choose the key id would let any
	 * user claim any identity the pattern admits.
	 */
	@Test
	void aUserFacingRoleThatLetsTheRequesterChooseTheKeyIdIsRefused() {
		String usersMount = vault().mountSshCa("ssh-users", "ec", 256);
		ObjectNode role = vault().userRole(usersMount);
		role.put("allow_user_key_ids", true);
		vault().writeRole(usersMount, "users", role);

		ApiProblemException problem = adoptionRefused("user", usersMount + "/roles/users", "ecdsa-p256");

		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.getMessage()).contains("allow_user_key_ids=true").contains("any identity");
	}

	/**
	 * One mount holds one CA key. Naming the session CA's mount for the user-facing
	 * CA would make every certificate a user can get from Vault a certificate nodes
	 * accept.
	 */
	@Test
	void theSessionCasMountCannotAlsoBackTheUserFacingCa() {
		String mount = sessionMount();
		adopt("session", mount + "/roles/session");
		vault().writeRole(mount, "users", vault().userRole(mount));

		ApiProblemException problem = adoptionRefused("user", mount + "/roles/users", "ecdsa-p256");

		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.getMessage()).contains("Vault mount '" + mount + "'")
				.contains("holds, or held, the 'session' CA's key");
	}

	/**
	 * The other direction: the session CA cannot be rotated onto the user-facing
	 * CA's mount.
	 */
	@Test
	void theUserFacingCasMountCannotAlsoBackTheSessionCa() {
		String usersMount = vault().mountSshCa("ssh-users", "ec", 256);
		vault().writeRole(usersMount, "users", vault().userRole(usersMount));
		adopt("user", usersMount + "/roles/users");
		vault().writeRole(usersMount, "session", vault().sessionRole());

		ApiProblemException problem = adoptionRefused("session", usersMount + "/roles/session", "ecdsa-p256");

		assertThat(problem.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(problem.getMessage()).contains("holds, or held, the 'user' CA's key");
	}

	/**
	 * The user-facing CA moves off a mount; the old CA drains to expired and its
	 * row is deleted. The mount still holds the old key, and Vault still signs with
	 * it for every user whose policy allows its old role - so it can never become
	 * the session CA, which nodes trust. Refused while the row is merely expired,
	 * and still refused once no row is left.
	 */
	@Test
	void aRetiredUserCaMountCannotBeReadoptedAsTheSessionCaEvenAfterItsRowIsDeleted() {
		String retired = vault().mountSshCa("ssh-users", "ec", 256);
		vault().writeRole(retired, "users", vault().userRole(retired));
		CaConfig retiredCa = adopt("user", retired + "/roles/users");
		String replacement = vault().mountSshCa("ssh-users", "ec", 256);
		vault().writeRole(replacement, "users", vault().userRole(replacement));
		rotateAndPromote(retiredCa, "vault", replacement + "/roles/users");
		drainOutgoing("user");
		assertThat(caConfigs.findById(retiredCa.id()).block().rotationState()).isEqualTo("expired");
		vault().writeRole(retired, "session", vault().sessionRole());

		ApiProblemException whileExpired = adoptionRefused("session", retired + "/roles/session", "ecdsa-p256");
		assertThat(whileExpired.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(whileExpired.getMessage()).contains("the 'user' CA's key");

		caConfigService.delete(retiredCa.id(), ACTOR).block();
		assertThat(caConfigs.findById(retiredCa.id()).block()).isNull();

		ApiProblemException afterDelete = adoptionRefused("session", retired + "/roles/session", "ecdsa-p256");
		assertThat(afterDelete.type()).isEqualTo(ApiProblemType.CONFLICT);
		assertThat(afterDelete.getMessage()).contains("Vault mount '" + retired + "'")
				.contains("holds, or held, the 'user' CA's key");
	}

	/**
	 * Two operators adopt one mount for two kinds at the same moment. The claim on
	 * the mount is the database's primary key, so exactly one adoption wins.
	 */
	@Test
	void concurrentAdoptionsOfOneMountForTwoKindsLetExactlyOneThrough() {
		String mount = vault().mountSshCa("ssh-race", "ec", 256);
		vault().writeRole(mount, "session", vault().sessionRole());
		vault().writeRole(mount, "users", vault().userRole(mount));
		CaConfig session = caConfigs.findByCaKindAndRotationState("session", "active").block();
		CaConfig user = caConfigs.findByCaKindAndRotationState("user", "active").block();

		reactor.util.function.Tuple2<String, String> outcomes = reactor.core.publisher.Mono.zip(
				outcome(caConfigService.rotate(session.id(), ACTOR, "vault", mount + "/roles/session", "ecdsa-p256")),
				outcome(caConfigService.rotate(user.id(), ACTOR, "vault", mount + "/roles/users", "ecdsa-p256")))
				.block(Duration.ofSeconds(60));

		assertThat(List.of(outcomes.getT1(), outcomes.getT2())).containsExactlyInAnyOrder("adopted", "refused");
	}

	private static reactor.core.publisher.Mono<String> outcome(reactor.core.publisher.Mono<CaConfig> rotation) {
		return rotation.map(adopted -> "adopted")
				.onErrorResume(ApiProblemException.class, refused -> reactor.core.publisher.Mono.just("refused"))
				.subscribeOn(reactor.core.scheduler.Schedulers.boundedElastic());
	}

	@Test
	void anAlgorithmTheBackendCannotProduceIsRejectedAtValidationBeforeVaultIsAsked() {
		String mount = sessionMount();
		int callsBefore = proxy().calls().size();

		ApiProblemException problem = adoptionRefused("session", mount + "/roles/session", "ecdsa-p384");

		assertThat(problem.type()).isEqualTo(ApiProblemType.VALIDATION);
		assertThat(problem.getMessage()).contains("ecdsa-p384").contains("ecdsa-p256");
		assertThat(proxy().calls()).hasSize(callsBefore);
	}

	@Test
	void aMountWhoseCaIsNotP256IsRefusedAtAdoption() {
		String p384 = vault().mountSshCa("ssh-p384", "ec", 384);
		vault().writeRole(p384, "session", vault().sessionRole());
		assertThat(adoptionRefused("session", p384 + "/roles/session", "ecdsa-p256").getMessage())
				.contains("ecdsa-sha2-nistp384");

		String rsa = vault().mountSshCa("ssh-rsa", "rsa", 2048);
		vault().writeRole(rsa, "session", vault().sessionRole());
		assertThat(adoptionRefused("session", rsa + "/roles/session", "ecdsa-p256").getMessage()).contains("ssh-rsa");
	}

	@Test
	void rolesThatWouldSignOutsideTheProfileAreRefusedAtAdoption() {
		String mount = vault().mountSshCa("ssh-session", "ec", 256);

		ObjectNode noKeyIds = vault().sessionRole();
		noKeyIds.put("allow_user_key_ids", false);
		vault().writeRole(mount, "no-key-ids", noKeyIds);
		assertThat(adoptionRefused("session", mount + "/roles/no-key-ids", "ecdsa-p256").getMessage())
				.contains("allow_user_key_ids=true");

		// Vault's own default not_before_duration is 30 s.
		ObjectNode defaultBackdate = vault().sessionRole();
		defaultBackdate.remove("not_before_duration");
		vault().writeRole(mount, "default-backdate", defaultBackdate);
		assertThat(adoptionRefused("session", mount + "/roles/default-backdate", "ecdsa-p256").getMessage())
				.contains("not_before_duration=30s");

		ObjectNode defaultExtensions = vault().sessionRole();
		defaultExtensions.putObject("default_extensions").put("permit-pty", "");
		vault().writeRole(mount, "default-extensions", defaultExtensions);
		assertThat(adoptionRefused("session", mount + "/roles/default-extensions", "ecdsa-p256").getMessage())
				.contains("default_extensions");

		assertThat(adoptionRefused("session", mount + "/roles/does-not-exist", "ecdsa-p256").getMessage())
				.contains("could not read the role");
	}

	@Test
	void aSealedVaultFailsSigningClosedAndSigningResumesOnceUnsealed() {
		String mount = sessionMount();
		adopt("session", mount + "/roles/session");
		EnrolledGateway gateway = enroll("gw-vault-sealed-" + unique());
		vault().seal();
		sealed = true;

		assertSigningUnavailable(gateway, List.of("shell"));
		assertThat(caConfigs.findByCaKindAndRotationState("session", "active").block().backend()).isEqualTo("vault");

		vault().unseal();
		sealed = false;
		assertThat(signSessionCertificate(gateway, signingToken(gateway, UUID.randomUUID(), List.of("shell")),
				innerKeyBlob(), null).getCertificateLine()).startsWith("ecdsa-sha2-nistp256-cert-v01@openssh.com");
	}

	@Test
	void anUnreachableOrHungVaultFailsSigningClosed() {
		String mount = sessionMount();
		adopt("session", mount + "/roles/session");
		EnrolledGateway gateway = enroll("gw-vault-down-" + unique());

		proxy().mode(RecordingVaultProxy.Mode.DROP);
		assertSigningUnavailable(gateway, List.of("shell"));

		proxy().mode(RecordingVaultProxy.Mode.HANG);
		long started = System.nanoTime();
		assertSigningUnavailable(gateway, List.of("shell"));
		assertThat(Duration.ofNanos(System.nanoTime() - started)).as("bounded by sessionlayer.ca.vault.timeout")
				.isLessThan(VAULT_TIMEOUT.plusSeconds(8));
	}

	@Test
	void aVaultErrorFailsSigningClosed() {
		String mount = sessionMount();
		adopt("session", mount + "/roles/session");
		EnrolledGateway gateway = enroll("gw-vault-error-" + unique());
		vault().deleteRole(mount, "session");

		assertSigningRefused(gateway, List.of("shell"));
	}

	/**
	 * The role is the operator's and can change after adoption. A default extension
	 * added later reaches every certificate whose grant carries none; the Control
	 * Plane catches it on the next certificate.
	 */
	@Test
	void aRoleChangedAfterAdoptionIsCaughtOnTheNextCertificate() {
		String mount = sessionMount();
		adopt("session", mount + "/roles/session");
		EnrolledGateway gateway = enroll("gw-vault-drift-" + unique());
		ObjectNode drifted = vault().sessionRole();
		drifted.put("allowed_extensions", "permit-pty,permit-agent-forwarding");
		drifted.putObject("default_extensions").put("permit-agent-forwarding", "");
		vault().writeRole(mount, "session", drifted);

		assertSigningRefused(gateway, List.of("exec"));
	}

	/**
	 * A key changed in place on the mount signs certificates no node trusts. They
	 * are refused; moving to a new key is a rotation.
	 */
	@Test
	void aCaKeyReplacedOnTheMountAfterAdoptionFailsClosedUntilRotated() {
		String mount = sessionMount();
		CaConfig adopted = adopt("session", mount + "/roles/session");
		EnrolledGateway gateway = enroll("gw-vault-rekey-" + unique());
		vault().replaceCa(mount);

		assertSigningRefused(gateway, List.of("shell"));

		// Re-adopting the same mount and role pins the new key and keeps the old one
		// trusted through the overlap.
		CaConfig readopted = rotateAndPromote(adopted, "vault", mount + "/roles/session");
		assertThat(readopted.id()).isNotEqualTo(adopted.id());
		assertThat(signSessionCertificate(gateway, signingToken(gateway, UUID.randomUUID(), List.of("shell")),
				innerKeyBlob(), null).getCertificateLine()).isNotBlank();
	}

	@Test
	void rotatingOntoANewMountKeepsTheOldVaultCaTrustedThroughTheOverlap() {
		String first = sessionMount();
		CaConfig firstCa = adopt("session", first + "/roles/session");
		String second = sessionMount();

		CaConfig secondCa = rotateAndPromote(firstCa, "vault", second + "/roles/session");

		assertThat(caConfigs.findById(firstCa.id()).block().rotationState()).isEqualTo("outgoing");
		assertThat(secondCa.rotationState()).isEqualTo("active");
		List<byte[]> trusted = caRotation.trustedCaKeys("session").block().stream()
				.map(AbstractVaultCaBackendIT::blobOf).toList();
		assertThat(trusted).anySatisfy(key -> assertThat(key).isEqualTo(blobOf(vault().caPublicKeyLine(first))))
				.anySatisfy(key -> assertThat(key).isEqualTo(blobOf(vault().caPublicKeyLine(second))));
		assertThat(caSigner.activeSigner("session").block().caPublicKeyBlob())
				.isEqualTo(blobOf(vault().caPublicKeyLine(second)));

		drainOutgoing("session");
		assertThat(caRotation.trustedCaKeys("session").block().stream().map(AbstractVaultCaBackendIT::blobOf))
				.noneSatisfy(key -> assertThat(key).isEqualTo(blobOf(vault().caPublicKeyLine(first))));
	}

	@Test
	void aVaultBackedHostCaSignsGatewayHostCertificates() throws Exception {
		String mount = vault().mountSshCa("ssh-host", "ec", 256);
		vault().writeRole(mount, "gateway-host", vault().hostRole());
		adopt("host", mount + "/roles/gateway-host");
		String name = "gw-vault-host-" + unique();
		EnrolledGateway gateway = enroll(name);
		Node registeredNode = nodes
				.save(Node.create("node-" + unique(), null,
						JsonNodeFactory.instance.objectNode().put("vaultzone", unique()), "agent", "active", null))
				.block();

		SignGatewayHostCertificateResponse response = signHostCertificate(gateway, registeredNode);

		try (GenericContainer<?> node = TestSshNode.start(vault().caPublicKeyLine(mount))) {
			TestSshNode.installCertificate(node, "/tmp/host-cert.pub", response.getCertificateLine());
			Listing listing = Listing.parse(TestSshNode.inspectCertificate(node, "/tmp/host-cert.pub"));
			assertThat(listing.type()).isEqualTo("ecdsa-sha2-nistp256-cert-v01@openssh.com host certificate");
			assertThat(listing.keyId()).isEqualTo("gateway-host:" + name);
			assertThat(listing.principals()).as("the registered name; no alias suffix is configured here")
					.containsExactly(registeredNode.name());
			assertThat(listing.criticalOptions()).isEmpty();
			assertThat(listing.extensions()).isEmpty();
			assertThat(listing.signingCa())
					.contains(SshEcdsaPublicKeys.fingerprint(blobOf(vault().caPublicKeyLine(mount))));
		}
	}

	private String signingToken(EnrolledGateway gateway, UUID sessionId, List<String> capabilities) {
		return signingTokens
				.mint(gateway.gatewayId(), sessionId, UUID.randomUUID(), "deploy", capabilities, "10.0.0.0/8").block();
	}

	private static byte[] innerKeyBlob() {
		return MtlsTestSupport.opensshPublicKeyBlob((ECPublicKey) MtlsTestSupport.generateEcKeyPair().getPublic());
	}

	/**
	 * Vault refused, or returned a certificate that failed a check: not retried.
	 */
	private void assertSigningRefused(EnrolledGateway gateway, List<String> capabilities) {
		assertSigningFailsClosed(gateway, capabilities, Status.Code.FAILED_PRECONDITION,
				"certificate authority refused to sign", "ca_signing_failed");
	}

	/** Vault sealed, unreachable or hung: an outage the Gateway fails over on. */
	private void assertSigningUnavailable(EnrolledGateway gateway, List<String> capabilities) {
		assertSigningFailsClosed(gateway, capabilities, Status.Code.UNAVAILABLE, "certificate authority unavailable",
				"ca_unavailable");
	}

	private void assertSigningFailsClosed(EnrolledGateway gateway, List<String> capabilities, Status.Code code,
			String description, String auditReason) {
		String token = signingToken(gateway, UUID.randomUUID(), capabilities);
		StatusRuntimeException refused = catchThrowableOfType(StatusRuntimeException.class,
				() -> signSessionCertificate(gateway, token, innerKeyBlob(), null));
		assertThat(refused).as("signing must fail closed").isNotNull();
		assertThat(refused.getStatus().getCode()).isEqualTo(code);
		assertThat(refused.getStatus().getDescription()).isEqualTo(description);
		Long denied = db
				.sql("SELECT count(*) FROM runtime.audit_event WHERE action = 'session.sign' "
						+ "AND outcome = 'denied' AND actor = :actor AND detail->>'reason' = :reason")
				.bind("actor", gateway.gatewayId().toString()).bind("reason", auditReason)
				.map(row -> row.get(0, Long.class)).one().block();
		assertThat(denied).as("the refusal is audited").isPositive();
	}

	private String signedOnSessionCa(String mount) {
		VaultDevServer.Response response = vault().signAs(null, mount, "session",
				SshEcdsaPublicKeys.toAuthorizedKey((ECPublicKey) MtlsTestSupport.generateEcKeyPair().getPublic(),
						CaKeyType.ECDSA_NISTP256, null),
				"deploy", "mallory@corp");
		return response.body().path("data").path("signed_key").asString();
	}

	protected ResolvedIdentity resolveUserCert(byte[] blob) {
		EnrolledGateway gateway = enroll("gw-vault-outer-" + unique());
		SslContext ssl = MtlsTestSupport.clientSslContext(caCertificate(), gateway.certificate(),
				gateway.keyPair().getPrivate());
		ManagedChannel channel = MtlsTestSupport.channel(grpcPort(), ssl);
		try {
			return OuterLegAuthGrpc
					.newBlockingStub(channel).resolveUserCert(ResolveUserCertRequest.newBuilder()
							.setCertificateBlob(ByteString.copyFrom(blob)).setSourceIp("10.50.0.1").build())
					.getIdentity();
		} finally {
			shutdown(channel);
		}
	}

	/**
	 * A host certificate for {@code node}, the way a Gateway gets one: a ProxyJump
	 * hop decision for an identity allowed on the node, then the signature that
	 * consumes it.
	 */
	private SignGatewayHostCertificateResponse signHostCertificate(EnrolledGateway gateway, Node node)
			throws Exception {
		String identity = "hop-" + unique() + "@corp.example";
		JsonNodeFactory json = JsonNodeFactory.instance;
		ObjectNode identitySelector = json.objectNode();
		identitySelector.set("identities", json.arrayNode().add(identity));
		ObjectNode labelSelector = json.objectNode();
		labelSelector.set("vaultzone",
				json.objectNode().put("op", "eq").put("value", node.resolvedLabels().get("vaultzone").asString()));
		dpRules.save(DpRule.create("rule-vault-host-" + unique(), identitySelector, labelSelector, null,
				List.of("deploy"), 3600, List.of("shell"), "allow", "api")).block();
		SslContext ssl = MtlsTestSupport.clientSslContext(caCertificate(), gateway.certificate(),
				gateway.keyPair().getPrivate());
		ManagedChannel channel = MtlsTestSupport.channel(grpcPort(), ssl);
		try {
			DecisionContext hop = DecisionContext
					.parseFrom(AuthorizationGrpc.newBlockingStub(channel)
							.authorize(AuthorizeRequest.newBuilder()
									.setPurpose(AuthorizePurpose.AUTHORIZE_PURPOSE_PROXY_JUMP_HOP).setIdentity(identity)
									.setNodeName(node.name()).setSourceIp("10.70.0.1").build())
							.getSignedContext());
			return HostCertSigningGrpc.newBlockingStub(channel)
					.signGatewayHostCertificate(SignGatewayHostCertificateRequest.newBuilder()
							.setHostPublicKey(ByteString.copyFrom(innerKeyBlob()))
							.setHopDecisionId(hop.getHopDecisionId()).setNodeId(hop.getNodeId()).build());
		} finally {
			shutdown(channel);
		}
	}

	protected static String unique() {
		return UUID.randomUUID().toString().substring(0, 8);
	}

	/** {@code ssh-keygen -L} output, as an operator reads it. */
	record Listing(String type, String signingCa, String keyId, Instant validFrom, Instant validTo,
			List<String> principals, List<String> criticalOptions, List<String> extensions) {

		private static final Pattern FIELD = Pattern.compile("^\\s+([A-Za-z ]+):\\s*(.*)$");
		private static final Pattern VALID = Pattern.compile("from (\\S+) to (\\S+)");

		static Listing parse(String output) {
			String type = null;
			String signingCa = null;
			String keyId = null;
			Instant from = null;
			Instant to = null;
			List<String> principals = new ArrayList<>();
			List<String> critical = new ArrayList<>();
			List<String> extensions = new ArrayList<>();
			List<String> section = null;
			for (String line : output.split("\n")) {
				Matcher field = FIELD.matcher(line);
				if (field.matches() && !line.startsWith("\t\t") && !line.startsWith("                ")) {
					String name = field.group(1).trim();
					String value = field.group(2).trim();
					section = null;
					switch (name) {
						case "Type" -> type = value;
						case "Signing CA" -> signingCa = value;
						case "Key ID" -> keyId = value.replaceAll("^\"|\"$", "");
						case "Valid" -> {
							Matcher valid = VALID.matcher(value);
							if (valid.find()) {
								from = LocalDateTime.parse(valid.group(1)).toInstant(ZoneOffset.UTC);
								to = LocalDateTime.parse(valid.group(2)).toInstant(ZoneOffset.UTC);
							}
						}
						case "Principals" -> section = value.isEmpty() ? principals : null;
						case "Critical Options" -> section = "(none)".equals(value) ? null : critical;
						case "Extensions" -> section = "(none)".equals(value) ? null : extensions;
						default -> {
							// Public key, Serial: not part of the profile under test.
						}
					}
				} else if (section != null && !line.isBlank()) {
					section.add(line.trim());
				}
			}
			return new Listing(type, signingCa, keyId, from, to, List.copyOf(principals), List.copyOf(critical),
					List.copyOf(extensions));
		}
	}
}
