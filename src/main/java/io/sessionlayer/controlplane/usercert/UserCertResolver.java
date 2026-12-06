package io.sessionlayer.controlplane.usercert;

import io.sessionlayer.controlplane.audit.AuditEventStore;
import io.sessionlayer.controlplane.authz.IdentityMatching;
import io.sessionlayer.controlplane.ca.CaRotationService;
import io.sessionlayer.controlplane.ca.CaRotationService.TrustedCa;
import io.sessionlayer.controlplane.ca.backend.vault.VaultUserCertIdentity;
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
	private final VaultUserCertIdentity vaultIdentity;
	private final IdentityMatching identities;

	public UserCertResolver(CaRotationService caRotation, AuditEventStore audit, VaultUserCertIdentity vaultIdentity,
			IdentityMatching identities) {
		this.caRotation = caRotation;
		this.audit = audit;
		this.vaultIdentity = vaultIdentity;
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
			boolean vault = issuedByVault(trusted, verdict.trustedCa());
			if (vault) {
				// Users sign these themselves in Vault, which derives the key id from the
				// signing token: an operator pattern decides which key ids name whom.
				VaultUserCertIdentity.Mapping mapping = vaultIdentity.map(identity);
				if (!mapping.mapped()) {
					return audit("system", "denied", mapping.refusal(), sourceIp).then(Mono.empty());
				}
				identity = mapping.identity();
			}
			// A self-signed Vault key id names a person; a service-account principal
			// comes only from a CA the operator runs. Either way, an identity that could
			// pass for another is refused here, not folded later.
			String refusal = identities.refusal(identity, !vault);
			if (refusal != null) {
				return audit("system", "denied", refusal, sourceIp).then(Mono.empty());
			}
			String resolved = identity;
			return audit(resolved, "success", "ok", sourceIp).thenReturn(new Resolved(resolved, verdict.principals()));
		}).onErrorResume(err -> audit("system", "error", "evaluation_error", sourceIp).then(Mono.empty()));
	}

	private static boolean issuedByVault(List<TrustedCa> trusted, String matchedLine) {
		return trusted.stream().anyMatch(ca -> ca.authorizedKey().equals(matchedLine) && "vault".equals(ca.backend()));
	}

	private Mono<Void> audit(String actor, String outcome, String reason, String sourceIp) {
		return audit.record(actor, null, "usercert.resolve", outcome, null, null,
				Map.of("reason", reason, "source_ip", sourceIp == null ? "" : sourceIp));
	}
}
