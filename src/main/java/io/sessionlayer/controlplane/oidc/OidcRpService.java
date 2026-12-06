package io.sessionlayer.controlplane.oidc;

import com.nimbusds.jwt.SignedJWT;
import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.audit.AuditEventStore.AuditRecord;
import io.sessionlayer.controlplane.auth.Secrets;
import io.sessionlayer.controlplane.authz.AuditSourceIp;
import io.sessionlayer.controlplane.data.runtime.OidcLoginRepository;
import io.sessionlayer.controlplane.groups.GroupSnapshotService;
import io.sessionlayer.controlplane.groups.GroupSnapshotSource;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.r2dbc.core.DatabaseClient;
import org.springframework.stereotype.Service;
import org.springframework.web.util.UriComponentsBuilder;
import reactor.core.publisher.Mono;

@Service
public class OidcRpService {

	private static final Duration LOGIN_TTL = Duration.ofMinutes(10);

	private static final String CONSUME_STATE = """
			UPDATE runtime.oidc_login SET consumed_at = now()
			WHERE state_hash = :hash AND consumed_at IS NULL AND expires_at > now()
			RETURNING id, purpose, device_flow_id, source_ip, binding_hash""";

	private static final String FINISH = """
			UPDATE runtime.oidc_login SET status = :status, resolved_identity = :identity WHERE id = :id""";

	private static final String ISSUE_CONFIRMATION = """
			UPDATE runtime.oidc_login SET confirm_hash = :confirm
			WHERE id = :id AND purpose = 'device' AND status = 'completed' AND confirm_hash IS NULL
			  AND decided_at IS NULL""";

	/**
	 * Single-use, from the browser that entered the code, with the token only the
	 * confirmation page carried, and within five minutes of the IdP callback.
	 */
	private static final String CONSUME_CONFIRMATION = """
			UPDATE runtime.oidc_login SET decided_at = now()
			WHERE id = :id AND purpose = 'device' AND status = 'completed' AND decided_at IS NULL
			  AND confirm_hash = :confirm AND binding_hash = :binding
			  AND consumed_at > now() - interval '5 minutes'
			RETURNING device_flow_id, resolved_identity""";

	private final OidcMetadataService metadata;
	private final OidcProperties properties;
	private final StateDerivation derivation;
	private final OidcLoginRepository logins;
	private final OidcClient client;
	private final IdTokenValidator idTokenValidator;
	private final AuditEventStore audit;
	private final GroupSnapshotService groupSnapshots;
	private final DatabaseClient db;

	public OidcRpService(OidcMetadataService metadata, OidcProperties properties, StateDerivation derivation,
			OidcLoginRepository logins, OidcClient client, IdTokenValidator idTokenValidator, AuditEventStore audit,
			GroupSnapshotService groupSnapshots, DatabaseClient db) {
		this.metadata = metadata;
		this.properties = properties;
		this.derivation = derivation;
		this.logins = logins;
		this.client = client;
		this.idTokenValidator = idTokenValidator;
		this.audit = audit;
		this.groupSnapshots = groupSnapshots;
		this.db = db;
	}

	public record LoginResult(UUID loginId, String identity, List<String> groups, String purpose, UUID deviceFlowId,
			String browserSourceIp, boolean success) {
	}

	/** The device flow a confirmed sign-in decides, and who decided it. */
	public record Confirmation(UUID deviceFlowId, String identity) {
	}

	/** The IdP callback arrived in a browser other than the one that began it. */
	public static final class BrowserMismatch extends RuntimeException {
		public BrowserMismatch() {
			super("the sign-in was begun in another browser");
		}
	}

	public Mono<String> beginLogin(String purpose, UUID deviceFlowId, String browserSourceIp) {
		return beginLogin(purpose, deviceFlowId, browserSourceIp, null);
	}

	/**
	 * @param bindingHash
	 *            SHA-256 of a secret the beginning browser holds in a cookie; when
	 *            set, the callback is honoured only from a browser presenting it
	 *            (RFC 9700 §4.7.1: state bound to the user agent)
	 */
	public Mono<String> beginLogin(String purpose, UUID deviceFlowId, String browserSourceIp, String bindingHash) {
		String state = Secrets.randomToken(32);
		String stateHash = Secrets.sha256Hex(state);
		return logins
				.save(io.sessionlayer.controlplane.data.runtime.OidcLogin.create(stateHash, purpose, deviceFlowId,
						browserSourceIp, bindingHash, Instant.now().plus(LOGIN_TTL)))
				.then(metadata.discovery()).map(discovery -> authorizeUrl(discovery, state));
	}

	/**
	 * Issues the anti-CSRF token for the confirmation page of a completed device
	 * sign-in; once per sign-in, so a reloaded callback cannot mint a second one.
	 */
	public Mono<String> issueConfirmation(UUID loginId) {
		String token = Secrets.randomToken(32);
		return db.sql(ISSUE_CONFIRMATION).bind("confirm", Secrets.sha256Hex(token)).bind("id", loginId).fetch()
				.rowsUpdated().filter(updated -> updated == 1).map(updated -> token);
	}

	/** Spends the confirmation; empty if any condition of the decision fails. */
	public Mono<Confirmation> consumeConfirmation(UUID loginId, String token, String bindingSecret) {
		if (loginId == null || token == null || token.isBlank() || bindingSecret == null || bindingSecret.isBlank()) {
			return Mono.empty();
		}
		return db.sql(CONSUME_CONFIRMATION).bind("id", loginId).bind("confirm", Secrets.sha256Hex(token))
				.bind("binding", Secrets.sha256Hex(bindingSecret))
				.map((row, meta) -> new Confirmation(row.get("device_flow_id", UUID.class),
						row.get("resolved_identity", String.class)))
				.one();
	}

	private String authorizeUrl(OidcDiscovery discovery, String state) {
		return UriComponentsBuilder.fromUriString(discovery.authorizationEndpoint()).queryParam("response_type", "code")
				.queryParam("client_id", properties.getClientId())
				.queryParam("redirect_uri", properties.getRedirectUri())
				.queryParam("scope", String.join(" ", properties.getScopes())).queryParam("state", state)
				.queryParam("nonce", derivation.nonce(state)).queryParam("code_challenge", derivation.challenge(state))
				.queryParam("code_challenge_method", "S256").build().encode().toUriString();
	}

	public Mono<LoginResult> handleCallback(String code, String state, String browserSourceIp) {
		return handleCallback(code, state, browserSourceIp, null);
	}

	/**
	 * @param bindingSecret
	 *            the browser's binding cookie, required when the sign-in was begun
	 *            with a binding; checked after the state is spent and before the
	 *            code is exchanged
	 */
	public Mono<LoginResult> handleCallback(String code, String state, String browserSourceIp, String bindingSecret) {
		if (code == null || code.isBlank() || state == null || state.isBlank()) {
			return Mono.error(new IdTokenValidator.InvalidIdToken("missing code/state"));
		}
		String stateHash = Secrets.sha256Hex(state);
		return db.sql(CONSUME_STATE).bind("hash", stateHash)
				.map((row, meta) -> new Consumed(row.get("id", UUID.class), row.get("purpose", String.class),
						row.get("device_flow_id", UUID.class), row.get("binding_hash", String.class)))
				.one().switchIfEmpty(Mono.error(new IdTokenValidator.InvalidIdToken("unknown/expired/replayed state")))
				.flatMap(consumed -> requireBinding(consumed, bindingSecret).then(metadata.discovery())
						.flatMap(discovery -> client.exchangeCode(discovery, code, derivation.verifier(state)))
						.flatMap(idToken -> idTokenValidator.validate(idToken, derivation.nonce(state))
								.flatMap(resolved -> captureGroups(idToken, resolved, consumed.purpose())
										.thenReturn(resolved)))
						.flatMap(resolved -> finish(consumed, resolved.identity(), "completed")
								.thenReturn(new LoginResult(consumed.id(), resolved.identity(), resolved.groups(),
										consumed.purpose(), consumed.deviceFlowId(), browserSourceIp, true))
								.flatMap(
										result -> audit
												.record(AuditRecord
														.builder(resolved.identity(), resolved.identity(), "oidc.login",
																"success")
														.detail(Map.of("purpose", consumed.purpose()))
														.sourceIp(auditableIp(browserSourceIp)).build())
												.thenReturn(result)))
						.onErrorResume(
								err -> finish(consumed, null, "failed")
										.then(audit.record(AuditRecord.builder("unknown", null, "oidc.login", "denied")
												.detail(Map.of("reason", reasonOf(err)))
												.sourceIp(auditableIp(browserSourceIp)).build()))
										.then(Mono.error(err))));
	}

	private record Consumed(UUID id, String purpose, UUID deviceFlowId, String bindingHash) {
	}

	private static Mono<Void> requireBinding(Consumed consumed, String bindingSecret) {
		if (consumed.bindingHash() == null) {
			return Mono.empty();
		}
		boolean bound = bindingSecret != null
				&& Secrets.constantTimeEquals(Secrets.sha256Hex(bindingSecret), consumed.bindingHash());
		return bound ? Mono.empty() : Mono.error(new BrowserMismatch());
	}

	private static String auditableIp(String sourceIp) {
		return AuditSourceIp.isCanonicalLiteral(sourceIp) ? sourceIp : null;
	}

	private static String reasonOf(Throwable err) {
		return err instanceof IdTokenValidator.InvalidIdToken invalid
				? invalid.reason()
				: err.getClass().getSimpleName();
	}

	// The token was issued moments ago by the code exchange, so its assertion
	// time is now. The capture never fails the sign-in. A token without the
	// groups claim asserts nothing: the browser carries the authorize request,
	// so a user can drop the groups scope, and reading that as "no groups"
	// would let them shed a denied group.
	private Mono<Boolean> captureGroups(String idToken, ResolvedIdentity resolved, String purpose) {
		GroupSnapshotSource source = "device".equals(purpose)
				? GroupSnapshotSource.DEVICE_FLOW
				: GroupSnapshotSource.WEB_LOGIN;
		List<String> groups = groupsClaimPresent(idToken) ? resolved.groups() : null;
		return groupSnapshots.capture(resolved.identity(), groups, Instant.now(), source, resolved.subject());
	}

	// Only reached for a token the validator has just accepted, so this reads
	// the claim set of a verified token and decides nothing beyond whether the
	// claim is there.
	private boolean groupsClaimPresent(String idToken) {
		try {
			return SignedJWT.parse(idToken).getJWTClaimsSet().getClaim(properties.getGroupsClaim()) != null;
		} catch (ParseException unparseable) {
			return false;
		}
	}

	private Mono<Long> finish(Consumed consumed, String identity, String status) {
		return db.sql(FINISH).bind("status", status).bind("id", consumed.id())
				.bind("identity", identity == null ? "" : identity).fetch().rowsUpdated();
	}
}
