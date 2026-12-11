package io.sessionlayer.controlplane.data;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Prints the newer-schema refusal as Spring Boot's APPLICATION FAILED TO START
 * block: one ERROR event, with no stack trace, that names both versions and the
 * way back.
 */
public class NewerSchemaFailureAnalyzer extends AbstractFailureAnalyzer<NewerSchemaException> {

	@Override
	protected FailureAnalysis analyze(Throwable rootFailure, NewerSchemaException cause) {
		return new FailureAnalysis(cause.getMessage(), """
				Start the release that migrated the database, or a newer one. Migrations only go \
				forward, so this release cannot run on the schema that release left.

				To roll back to this release, restore the database from the backup taken before \
				the upgrade, then start this release on it. Everything written since that backup \
				is lost with it. The steps are under Rollback in the Upgrades guide of the \
				SessionLayer documentation (docs/operations/upgrades.md#rollback).

				This Control Plane has not changed the database.""", cause);
	}
}
