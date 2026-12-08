package io.sessionlayer.controlplane.usercert;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.authz.Identities;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.ca.CaRotationService;
import io.sessionlayer.controlplane.ca.CaRotationService.TrustedCa;
import io.sessionlayer.controlplane.ca.cert.UserCertificateVerifier;
import io.sessionlayer.controlplane.ca.cert.UserCertificateVerifier.Verdict;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;
import reactor.core.publisher.Mono;

@Service
public class UserCertResolver {

	private static final Duration CLOCK_SKEW = Duration.ofSeconds(60);

	private final CaRotationService caRotation;
	private final AuditEventStore audit;
	private final UserCertKeyIds keyIds;
	private final IdentityMatching identities;

	public UserCertResolver(CaRotationService caRotation, AuditEventStore audit, UserCertKeyIds keyIds,
			IdentityMatching identities) {
		this.caRotation = caRotation;
		this.audit = audit;
		this.keyIds = keyIds;
		this.identities = identities;
	}

	public record Resolved(String identity, List<String> principals) {
	}

	public Mono<Resolved> resolve(byte[] certificateBlob, String sourceIp) {
		if (certificateBlob == null || certificateBlob.length == 0) {
			return audit("system", "denied", "empty_certificate", sourceIp).then(Mono.empty());
		}
		return caRotation.trustedCas("user").flatMap(trusted -> {
			Verdict verdict = UserCertificateVerifier.verify(certificateBlob,
					trusted.stream().map(TrustedCa::authorizedKey).toList(), sourceIp, Instant.now(), CLOCK_SKEW);
			if (!verdict.resolved()) {
				return audit("system", "denied", verdict.reason(), sourceIp).then(Mono.empty());
			}
			String identity = verdict.identity();
			KeyIdMapping keyIdMapping = keyIds.forBackend(backendOf(trusted, verdict.trustedCa()));
			if (keyIdMapping != null) {
				// The CA chose this key id, not the Control Plane: Vault derives it from the
				// token that signed, and an external CA from whatever its configuration
				// says. An operator pattern decides which key ids name whom.
				KeyIdMapping.Mapping mapping = keyIdMapping.map(identity);
				if (!mapping.mapped()) {
					return audit("system", "denied", mapping.refusal(), sourceIp).then(Mono.empty());
				}
				identity = mapping.identity();
				// Text an outside CA chose: a control, format, bidi or compatibility code
				// point is refused whatever the identity's shape, so none ever reaches a
				// decision or the audit log.
				if (!Identities.isIdentifier(identity)) {
					return audit("system", "denied", IdentityMatching.NOT_ACCEPTED, sourceIp).then(Mono.empty());
				}
			}
			// A mapped key id names a person; a service-account principal comes only
			// from a CA the Control Plane signs with itself. Either way, an identity that
			// could pass for another is refused here, not folded later.
			String refusal = identities.refusal(identity, keyIdMapping == null);
			if (refusal != null) {
				return audit("system", "denied", refusal, sourceIp).then(Mono.empty());
			}
			String resolved = identity;
			return audit(resolved, "success", "ok", sourceIp).thenReturn(new Resolved(resolved, verdict.principals()));
		}).onErrorResume(err -> audit("system", "error", "evaluation_error", sourceIp).then(Mono.empty()));
	}

	/**
	 * The backend of the trusted CA the certificate chained to. Each trusted line
	 * ends with its CA's unique name, so the line names one CA.
	 */
	private static String backendOf(List<TrustedCa> trusted, String matchedLine) {
		return trusted.stream().filter(ca -> ca.authorizedKey().equals(matchedLine)).map(TrustedCa::backend).findFirst()
				.orElse("");
	}

	private Mono<Void> audit(String actor, String outcome, String reason, String sourceIp) {
		return audit.record(actor, null, "usercert.resolve", outcome, null, null,
				Map.of("reason", reason, "source_ip", sourceIp == null ? "" : sourceIp));
	}
}
