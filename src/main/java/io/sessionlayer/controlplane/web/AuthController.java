package io.sessionlayer.controlplane.web;

import io.sessionlayer.controlplane.api.AuthApi;
import io.sessionlayer.controlplane.api.model.CreatePinRequest;
import io.sessionlayer.controlplane.api.model.IssueOtpRequest;
import io.sessionlayer.controlplane.api.model.IssueServiceAccountCredentialRequest;
import io.sessionlayer.controlplane.api.model.IssuedOtp;
import io.sessionlayer.controlplane.api.model.PinList;
import io.sessionlayer.controlplane.api.model.PinResource;
import io.sessionlayer.controlplane.api.model.PinRevocation;
import io.sessionlayer.controlplane.api.model.ServiceAccountCredentialList;
import io.sessionlayer.controlplane.api.model.ServiceAccountCredentialResource;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.machine.MachineIdentityService;
import io.sessionlayer.controlplane.machine.MachineIdentityService.IssuedCredential;
import io.sessionlayer.controlplane.otp.OtpService;
import io.sessionlayer.controlplane.pin.PinService;
import io.sessionlayer.controlplane.platform.PlatformAuthorization;
import io.sessionlayer.controlplane.platform.PlatformPermissions;
import io.sessionlayer.controlplane.platform.PlatformSubject;
import io.sessionlayer.controlplane.security.CurrentAuthentication;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.UUID;
import java.util.function.Function;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

@RestController
public class AuthController implements AuthApi {

	private final OtpService otpService;
	private final PinService pinService;
	private final MachineIdentityService machineIdentity;
	private final PlatformAuthorization platformAuthorization;
	private final CurrentAuthentication currentAuthentication;
	private final IdentityMatching identities;

	public AuthController(OtpService otpService, PinService pinService, MachineIdentityService machineIdentity,
			PlatformAuthorization platformAuthorization, CurrentAuthentication currentAuthentication,
			IdentityMatching identities) {
		this.otpService = otpService;
		this.pinService = pinService;
		this.machineIdentity = machineIdentity;
		this.platformAuthorization = platformAuthorization;
		this.currentAuthentication = currentAuthentication;
		this.identities = identities;
	}

	@Override
	public Mono<ResponseEntity<IssuedOtp>> issueOtp(Mono<IssueOtpRequest> issueOtpRequest, ServerWebExchange exchange) {
		return issueOtpRequest.flatMap(req -> withPermission(PlatformPermissions.USER_MANAGE,
				subject -> otpService
						.issue(req.getIdentity(), req.getAllowedPrincipals(), req.getSourceCidr(), req.getTtlSeconds(),
								subject.identity())
						.map(issued -> ResponseEntity.status(HttpStatus.CREATED)
								.body(new IssuedOtp(issued.id(), issued.otp(), toOffset(issued.expiresAt()))))
						.onErrorResume(IllegalArgumentException.class, badRequest())));
	}

	@Override
	public Mono<ResponseEntity<PinResource>> createPin(Mono<CreatePinRequest> createPinRequest,
			ServerWebExchange exchange) {
		return createPinRequest.flatMap(req -> withPermission(PlatformPermissions.USER_MANAGE,
				subject -> pinService
						.create(req.getFingerprint(), req.getIdentity(), req.getSourceCidr(), req.getPrincipals(),
								req.getTtlSeconds(), subject.identity())
						.map(pin -> ResponseEntity.status(HttpStatus.CREATED).body(toPinResource(pin)))
						.onErrorResume(IllegalArgumentException.class, badRequest())));
	}

	@Override
	public Mono<ResponseEntity<PinList>> listPins(String identity, ServerWebExchange exchange) {
		return withPermission(PlatformPermissions.USER_MANAGE, subject -> pinService.listActive(identity)
				.map(AuthController::toPinResource).collectList().map(pins -> ResponseEntity.ok(new PinList(pins))));
	}

	/**
	 * Offboarding: a pin authenticates on its own, so a person's standing shortcut
	 * is gone only when every one of their pins is. Idempotent.
	 */
	@Override
	public Mono<ResponseEntity<PinRevocation>> revokePinsForIdentity(String identity, ServerWebExchange exchange) {
		return withPermission(PlatformPermissions.USER_MANAGE, subject -> {
			if (identity == null || identity.isBlank()) {
				return Mono.error(ApiProblemException.malformed("identity must name whose pins to revoke"));
			}
			return pinService.revokeForIdentity(identity, subject.identity(), "admin_revocation")
					.map(count -> ResponseEntity.ok(new PinRevocation(identities.canonical(identity), count)))
					.onErrorMap(IllegalArgumentException.class,
							refused -> ApiProblemException.malformed(refused.getMessage()));
		});
	}

	@Override
	public Mono<ResponseEntity<Void>> revokePin(UUID pinId, ServerWebExchange exchange) {
		return withPermission(PlatformPermissions.USER_MANAGE,
				subject -> pinService.revoke(pinId, subject.identity(), "admin_revocation")
						.map(p -> ResponseEntity.noContent().<Void>build())
						.switchIfEmpty(Mono.just(ResponseEntity.notFound().build())));
	}

	@Override
	public Mono<ResponseEntity<ServiceAccountCredentialResource>> issueServiceAccountCredential(UUID serviceAccountId,
			Mono<IssueServiceAccountCredentialRequest> request, ServerWebExchange exchange) {
		return request.flatMap(req -> withPermission(PlatformPermissions.USER_MANAGE,
				subject -> machineIdentity
						.issueCredential(serviceAccountId, req.getCredentialType().getValue(), req.getPublicKeyPem(),
								req.getTtlSeconds(), Boolean.TRUE.equals(req.getNonExpiring()), subject.identity())
						.map(issued -> ResponseEntity.status(HttpStatus.CREATED).body(toCredentialResource(issued)))
						.onErrorResume(IllegalArgumentException.class, badRequest())));
	}

	@Override
	public Mono<ResponseEntity<ServiceAccountCredentialList>> listServiceAccountCredentials(UUID serviceAccountId,
			ServerWebExchange exchange) {
		return withPermission(PlatformPermissions.USER_MANAGE, subject -> {
			Instant now = Instant.now();
			return machineIdentity.listCredentials(serviceAccountId)
					.map(credential -> toCredentialResource(credential, null, now)).collectList()
					.map(list -> ResponseEntity.ok(new ServiceAccountCredentialList(list)));
		});
	}

	@Override
	public Mono<ResponseEntity<Void>> revokeServiceAccountCredential(UUID serviceAccountId, UUID credentialId,
			ServerWebExchange exchange) {
		return withPermission(PlatformPermissions.USER_MANAGE,
				subject -> machineIdentity.revokeCredential(serviceAccountId, credentialId, subject.identity())
						.map(c -> ResponseEntity.noContent().<Void>build())
						.switchIfEmpty(Mono.just(ResponseEntity.notFound().build())));
	}

	private <T> Mono<ResponseEntity<T>> withPermission(String permission,
			Function<PlatformSubject, Mono<ResponseEntity<T>>> action) {
		return currentAuthentication.subject()
				.flatMap(subject -> platformAuthorization.authorize(subject, permission, null)
						.flatMap(decision -> decision.allowed()
								? action.apply(subject)
								: Mono.just(ResponseEntity.status(HttpStatus.FORBIDDEN).<T>build())))
				.switchIfEmpty(Mono.just(ResponseEntity.status(HttpStatus.FORBIDDEN).build()));
	}

	private static <T> Function<Throwable, Mono<ResponseEntity<T>>> badRequest() {
		return e -> Mono.just(ResponseEntity.badRequest().build());
	}

	private static PinResource toPinResource(io.sessionlayer.controlplane.data.runtime.Pin pin) {
		// The pin's kind is its served origin: admin, or auto for a pin made after a
		// login.
		PinResource resource = new PinResource().id(pin.id()).fingerprint(pin.fingerprint()).identity(pin.identity())
				.principals(pin.principals()).expiresAt(toOffset(pin.expiresAt()))
				.origin(PinResource.OriginEnum.fromValue(pin.kind()));
		resource.setSourceCidr(pin.sourceCidr());
		resource.setRevokedAt(pin.revokedAt() == null ? null : toOffset(pin.revokedAt()));
		return resource;
	}

	private static ServiceAccountCredentialResource toCredentialResource(IssuedCredential issued) {
		return toCredentialResource(issued.credential(), issued.clientSecret(), Instant.now());
	}

	private static ServiceAccountCredentialResource toCredentialResource(
			io.sessionlayer.controlplane.data.runtime.ServiceAccountCredential credential, String clientSecret,
			Instant now) {
		ServiceAccountCredentialResource resource = new ServiceAccountCredentialResource(credential.id(),
				credential.serviceAccountId(), credential.credentialType(), credential.status(),
				toOffset(credential.issuedAt()), MachineIdentityService.expiringSoon(credential, now));
		resource.setFingerprint(credential.fingerprint());
		resource.setClientSecret(clientSecret);
		resource.setNotAfter(credential.notAfter() == null ? null : toOffset(credential.notAfter()));
		return resource;
	}

	private static OffsetDateTime toOffset(Instant instant) {
		return instant.atOffset(ZoneOffset.UTC);
	}
}
