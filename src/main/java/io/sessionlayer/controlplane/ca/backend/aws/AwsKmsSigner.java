package io.sessionlayer.controlplane.ca.backend.aws;

import io.sessionlayer.controlplane.ca.backend.CaSigningFailedException;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import software.amazon.awssdk.awscore.exception.AwsServiceException;
import software.amazon.awssdk.core.SdkBytes;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.services.kms.KmsClient;
import software.amazon.awssdk.services.kms.model.MessageType;
import software.amazon.awssdk.services.kms.model.SignRequest;
import software.amazon.awssdk.services.kms.model.SignResponse;
import software.amazon.awssdk.services.kms.model.SigningAlgorithmSpec;

public final class AwsKmsSigner implements KmsSigner {

	private final KmsClient kms;
	private final ECPublicKey publicKey;
	private final KmsKeyArn key;

	public AwsKmsSigner(KmsClient kms, ECPublicKey publicKey, KmsKeyArn key) {
		this.kms = kms;
		this.publicKey = publicKey;
		this.key = key;
	}

	@Override
	public ECPublicKey publicKey() {
		return publicKey;
	}

	@Override
	public byte[] signDigestDer(byte[] sha256Digest) {
		if (sha256Digest.length != 32) {
			throw new KmsSigningException(key.redacted(),
					"digest must be exactly 32 bytes (SHA-256), got " + sha256Digest.length);
		}
		SignResponse response;
		try {
			response = kms
					.sign(SignRequest.builder().keyId(key.keyArn()).signingAlgorithm(SigningAlgorithmSpec.ECDSA_SHA_256)
							.messageType(MessageType.DIGEST).message(SdkBytes.fromByteArray(sha256Digest)).build());
		} catch (RuntimeException e) {
			throw new KmsSigningException(key.redacted(), e);
		}
		if (!key.keyArn().equals(response.keyId())) {
			throw new KmsSigningException(key.redacted(),
					"the signature is attributed to a different key than the pinned one");
		}
		if (SigningAlgorithmSpec.ECDSA_SHA_256 != response.signingAlgorithm()) {
			throw new KmsSigningException(key.redacted(),
					"signature was produced with " + response.signingAlgorithm() + ", not ECDSA_SHA_256");
		}
		// The SDK returns an absent signature as null; fail as a signing refusal, not
		// an NPE with no key in its message.
		if (response.signature() == null) {
			throw new KmsSigningException(key.redacted(), "the response carried no signature");
		}
		byte[] signature = response.signature().asByteArray();
		if (!verifiesAgainstPinnedKey(signature, sha256Digest)) {
			throw new KmsSigningException(key.redacted(),
					"returned signature does not verify against the pinned public key");
		}
		return signature;
	}

	// The digest is verified as the message under NONEwithECDSA. That also refuses
	// a P1363 r||s signature in the DER position: the JCA verifier reads DER, so
	// it fails to decode and fails closed. KmsCaBackend's fromDer normalization
	// depends on this; a shape check would pass both encodings.
	private boolean verifiesAgainstPinnedKey(byte[] derSignature, byte[] digest) {
		try {
			Signature verifier = Signature.getInstance("NONEwithECDSA");
			verifier.initVerify(publicKey);
			verifier.update(digest);
			return verifier.verify(derSignature);
		} catch (IllegalArgumentException | GeneralSecurityException malformed) {
			return false;
		}
	}

	/**
	 * {@code getMessage()} carries no KMS response content, only the
	 * <b>account-redacted</b> key reference and the cause's class name.
	 * {@code GrpcErrors} logs it at WARN on every signing refusal, so an unredacted
	 * ARN would put the AWS account id in the logs, on the failure an operator is
	 * likeliest to paste into a ticket. The constructors take the redacted form so
	 * a caller cannot pass the full ARN by reaching for the obvious field.
	 */
	public static final class KmsSigningException extends CaSigningFailedException {
		KmsSigningException(String redactedKeyArn, Throwable cause) {
			super("KMS signing failed for key '" + redactedKeyArn + "' (" + cause.getClass().getSimpleName() + ")",
					cause, retryable(cause));
		}

		/**
		 * Retry only when KMS never answered (connect, TLS, timeout) or is overloaded
		 * or failing (throttling, 5xx). A disabled or deleted key, denied policy or
		 * wrong key usage is a 4xx refusal.
		 */
		static boolean retryable(Throwable cause) {
			if (cause instanceof SdkClientException) {
				return true;
			}
			if (cause instanceof AwsServiceException service) {
				return service.isThrottlingException() || service.statusCode() >= 500;
			}
			return transportFailure(cause);
		}

		KmsSigningException(String redactedKeyArn, String reason) {
			super("KMS signing failed for key '" + redactedKeyArn + "': " + reason);
		}
	}
}
