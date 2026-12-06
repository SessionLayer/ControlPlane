package io.sessionlayer.controlplane.ca.backend.vault;

import io.sessionlayer.controlplane.ca.CaKeyType;
import io.sessionlayer.controlplane.ca.CertificateRequest;
import io.sessionlayer.controlplane.ca.OpenSshCertificate;
import io.sessionlayer.controlplane.ca.SignerCapabilities;
import io.sessionlayer.controlplane.ca.SshCertSigner;
import io.sessionlayer.controlplane.ca.backend.CaSigningFailedException;
import io.sessionlayer.controlplane.ca.cert.CertificateParameters;
import io.sessionlayer.controlplane.ca.cert.OpenSshCertificateAssembler;
import io.sessionlayer.controlplane.ca.key.SshEcdsaPublicKeys;
import io.sessionlayer.controlplane.ca.sign.EcdsaSignatures;
import java.security.interfaces.ECPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * A CA whose private key lives in a Vault (or OpenBao) SSH secrets engine.
 * Unlike the raw-signing backends it overrides {@link #signCertificate}
 * wholesale: Vault assembles and signs the certificate itself, so the Control
 * Plane sends the subject's <b>public</b> key and the certificate parameters to
 * {@code POST /v1/<mount>/sign/<role>}, and checks what comes back
 * ({@link VaultSshCertificateCheck}) before returning it.
 *
 * <p>
 * The CA public key is the one pinned in {@code ca_key_material} when the CA
 * was adopted; this signer never reads it from Vault, so what nodes trust and
 * what every returned certificate is checked against are the same bytes.
 * Construction does no I/O.
 */
public final class VaultCaCertSigner implements SshCertSigner {

	private final CaKeyType keyType;
	private final VaultSshEngine engine;
	private final VaultSshKeyReference reference;
	private final ECPublicKey pinnedCaKey;
	private final OpenSshCertificateAssembler assembler;
	private final Clock clock;

	public VaultCaCertSigner(CaKeyType keyType, VaultSshEngine engine, VaultSshKeyReference reference,
			ECPublicKey pinnedCaKey) {
		this(keyType, engine, reference, pinnedCaKey, Clock.systemUTC());
	}

	VaultCaCertSigner(CaKeyType keyType, VaultSshEngine engine, VaultSshKeyReference reference, ECPublicKey pinnedCaKey,
			Clock clock) {
		this.keyType = keyType;
		this.engine = engine;
		this.reference = reference;
		this.pinnedCaKey = pinnedCaKey;
		this.assembler = new OpenSshCertificateAssembler();
		this.clock = clock;
	}

	@Override
	public CaKeyType keyType() {
		return keyType;
	}

	@Override
	public byte[] caPublicKeyBlob() {
		return SshEcdsaPublicKeys.encode(pinnedCaKey, keyType);
	}

	@Override
	public String caAuthorizedKey(String comment) {
		return SshEcdsaPublicKeys.toAuthorizedKey(pinnedCaKey, keyType, comment);
	}

	@Override
	public SignerCapabilities capabilities() {
		return SignerCapabilities.of(keyType);
	}

	@Override
	public OpenSshCertificate signCertificate(CertificateRequest request) {
		CertificateParameters params = request.parameters();
		requireSameCurve(request.subjectPublicKey());
		for (String principal : params.principals()) {
			if (principal.indexOf(',') >= 0) {
				// valid_principals is a comma-separated string in the Vault API, so a
				// principal containing a comma would be split into two.
				throw new VaultSigningException(reference,
						"a principal contains a comma, which the Vault API" + " cannot express");
			}
		}
		Instant sentAt = clock.instant();
		// Rounded down: Vault adds the TTL to its own clock, and the certificate must
		// not outlive the validity the caller asked for.
		long ttlSeconds = Duration.between(sentAt, params.validBefore()).getSeconds();
		if (ttlSeconds < 1) {
			throw new VaultSigningException(reference, "the requested validity has already ended");
		}
		VaultSshEngine.SignRequest signRequest = new VaultSshEngine.SignRequest(params.type(), params.keyId(),
				params.principals(), ttlSeconds, params.criticalOptions(), params.extensions());
		String subjectLine = SshEcdsaPublicKeys.toAuthorizedKey(request.subjectPublicKey(), keyType, null);
		VaultSshEngine.SignedCertificate signed;
		try {
			signed = engine.sign(reference.mount(), reference.role(), subjectLine, signRequest);
		} catch (VaultSshException failed) {
			throw new VaultSigningException(reference, failed);
		}
		VaultSshCertificateCheck.Verified verified;
		try {
			verified = VaultSshCertificateCheck.verify(signed.certificateLine(), keyType, request.subjectPublicKey(),
					params, ttlSeconds, pinnedCaKey, sentAt, clock.instant());
		} catch (VaultSshCertificateCheck.Mismatch mismatch) {
			throw new VaultSigningException(reference,
					"Vault returned a certificate that was refused: " + mismatch.getMessage());
		}
		// The line is rebuilt from the checked bytes, in the same shape every other
		// backend returns, rather than passed through as Vault formatted it.
		String line = assembler.toCertificateLine(keyType, verified.blob(), params.keyId());
		return new OpenSshCertificate(keyType, verified.blob(), line, verified.serial(), params.keyId(),
				verified.validAfter(), verified.validBefore());
	}

	@Override
	public EcdsaSignatures.RS rawSign(byte[] toBeSigned) {
		throw new UnsupportedOperationException(
				"Vault SSH engine returns a signed certificate directly; it exposes no raw-sign primitive");
	}

	private void requireSameCurve(ECPublicKey subject) {
		int subjectBytes = (subject.getParams().getCurve().getField().getFieldSize() + 7) / 8;
		if (subjectBytes != keyType.coordinateBytes()) {
			throw new IllegalArgumentException("subject key curve width " + subjectBytes + " != CA "
					+ keyType.algorithmId() + " (" + keyType.coordinateBytes() + ")");
		}
	}

	/**
	 * Vault did not produce a certificate this Control Plane will hand out: it was
	 * sealed, unreachable, slow or failing (retryable), or it refused or returned
	 * one that failed a check (not retryable). The message names the key reference
	 * and a fixed reason; Vault's own error text, scrubbed of credentials, stays in
	 * the cause for the log.
	 */
	public static final class VaultSigningException extends CaSigningFailedException {

		VaultSigningException(VaultSshKeyReference reference, String reason) {
			super("Vault signing failed for '" + reference.canonical() + "': " + reason);
		}

		VaultSigningException(VaultSshKeyReference reference, VaultSshException cause) {
			super("Vault signing failed for '" + reference.canonical() + "': " + describe(cause), cause,
					retryable(cause.kind()));
		}

		/**
		 * An outage - nothing answered, or Vault answered that it cannot serve (sealed
		 * or standby, 5xx) - rather than a refusal of this request.
		 */
		static boolean retryable(VaultSshException.Kind kind) {
			return switch (kind) {
				case UNREACHABLE, TIMEOUT, TLS, UNAVAILABLE, SERVER_ERROR -> true;
				case PERMISSION_DENIED, REJECTED, REDIRECTED, MALFORMED_RESPONSE, CREDENTIALS_UNAVAILABLE -> false;
			};
		}

		private static String describe(VaultSshException cause) {
			return switch (cause.kind()) {
				case UNREACHABLE -> "Vault could not be reached";
				case TIMEOUT -> "Vault did not answer within sessionlayer.ca.vault.timeout";
				case TLS -> "the TLS handshake with Vault failed";
				case UNAVAILABLE -> "Vault is sealed or unavailable (HTTP 503)";
				case PERMISSION_DENIED -> "Vault denied the request: check the token and its policy";
				case REJECTED -> "Vault refused the request (HTTP " + cause.status() + ")";
				case SERVER_ERROR -> "Vault failed the request (HTTP " + cause.status() + ")";
				case REDIRECTED -> "Vault answered with a redirect, which is not followed";
				case MALFORMED_RESPONSE -> "Vault's response was not a signed certificate";
				case CREDENTIALS_UNAVAILABLE -> "the Vault credential could not be read";
			};
		}
	}
}
