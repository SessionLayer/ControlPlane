package io.sessionlayer.controlplane.data;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Prints the dev-password refusal as Spring Boot's APPLICATION FAILED TO START
 * block, naming the environment variables an operator actually sets.
 */
public class InsecureDatabasePasswordFailureAnalyzer
		extends
			AbstractFailureAnalyzer<InsecureDatabasePasswordException> {

	@Override
	protected FailureAnalysis analyze(Throwable rootFailure, InsecureDatabasePasswordException cause) {
		return new FailureAnalysis(cause.getMessage() + " That value is printed in this project's source, so"
				+ " anyone who can reach the database could log in as the Control Plane's runtime role.", """
						Choose one random alphanumeric password (no quote or backslash: it is \
						substituted into an ALTER ROLE statement) and supply it, identically, as both

						    SPRING_FLYWAY_PLACEHOLDERS_CPRUNTIMEPASSWORD
						    SPRING_R2DBC_PASSWORD

						(the Helm chart takes both from the Secret named by secrets.existingSecret). \
						The first migration sets the role's password from the first; the second is \
						what the Control Plane logs in with. On a database that was already migrated \
						with the development value, also run ALTER ROLE cp_runtime PASSWORD '...' as \
						the owner: changing the placeholder later rotates nothing.

						For development and tests only, SESSIONLAYER_CA_LOCAL_ALLOW_DEV_KEK=true \
						accepts the development value deliberately. Never set it in production.""", cause);
	}
}
