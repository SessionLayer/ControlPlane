package io.sessionlayer.controlplane.recording;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Prints the recording-store refusal as Spring Boot's APPLICATION FAILED TO
 * START block, naming the environment variables an operator actually sets.
 */
public class WormStoreNotConfiguredFailureAnalyzer extends AbstractFailureAnalyzer<WormStoreNotConfiguredException> {

	@Override
	protected FailureAnalysis analyze(Throwable rootFailure, WormStoreNotConfiguredException cause) {
		return new FailureAnalysis(cause.getMessage() + " Every session is recorded, so the Control Plane needs a"
				+ " real object-lock-enabled store before it can start one.", """
						Point the Control Plane at your WORM store and give it its own credential:

						    SESSIONLAYER_RECORDING_WORM_ENDPOINT     the store's URL; for AWS S3, \
						https://s3.<region>.amazonaws.com with \
						SESSIONLAYER_RECORDING_WORM_PATH_STYLE_ACCESS=false
						    SESSIONLAYER_RECORDING_WORM_ACCESS_KEY   and
						    SESSIONLAYER_RECORDING_WORM_SECRET_KEY   a credential for the bucket, or leave \
						both unset to use the AWS default credential chain (an IAM role)

						The Helm chart takes the endpoint from recording.worm.endpoint and the \
						credential from the Secret named by secrets.existingSecret.

						For development and tests only, SESSIONLAYER_CA_LOCAL_ALLOW_DEV_KEK=true uses \
						the development SeaweedFS at http://localhost:8333 and its published \
						credential when they are unset. Never set it in production.""", cause);
	}
}
