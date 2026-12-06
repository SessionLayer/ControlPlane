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
		// The SDK models the signature as optional, so an absent one is a null here
		// rather than an exception - checked so it fails as a signing refusal and not
		// as a NullPointerException with no key in its message.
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

	// The digest is verified as the message under NONEwithECDSA, which is also
	// what refuses a P1363 r||s signature in the DER position: the JCA verifier
	// reads DER, so an unwrapped pair fails to decode and fails closed. That
	// discrimination is the whole point of KmsCaBackend's fromDer normalization,
	// so it cannot be left to a shape check that both encodings would pass.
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
	 * Fail-closed signing failure. {@code getMessage()} never carries KMS response
	 * content - only the <b>account-redacted</b> key reference and the failure's
	 * class name - so it is safe wherever a message alone is surfaced. That matters
	 * more here than it reads: {@code GrpcErrors} logs this message at WARN on
	 * every signing refusal, so an unredacted ARN would write the AWS account id
	 * into the Control Plane's logs on exactly the failure an operator is most
	 * likely to paste into a ticket. The constructors take the redacted form rather
	 * than redacting here, so a caller cannot pass the full ARN by reaching for the
	 * obvious field.
	 */
	public static final class KmsSigningException extends CaSigningFailedException {
		KmsSigningException(String redactedKeyArn, Throwable cause) {
			super("KMS signing failed for key '" + redactedKeyArn + "' (" + cause.getClass().getSimpleName() + ")",
					cause, retryable(cause));
		}

		/**
		 * KMS never answered (a client-side failure: connect, TLS, timeout), or
		 * answered that it is overloaded or failing (throttling, 5xx such as
		 * {@code KMSInternalException} or {@code DependencyTimeoutException}). A
		 * disabled or deleted key, a denied policy or a wrong key usage is a 4xx
		 * refusal and is not retried.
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
