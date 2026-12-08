package io.sessionlayer.controlplane.ca.backend.external;

import io.sessionlayer.controlplane.usercert.KeyIdMapping;
import jakarta.annotation.PostConstruct;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Trust-only external user CA settings ({@code sessionlayer.ca.external.*}). An
 * external CA needs no connection - the Control Plane never signs through it
 * and reads nothing from it - so the only settings are how the key ids of its
 * certificates map to identities.
 */
@ConfigurationProperties(prefix = "sessionlayer.ca.external")
public class ExternalCaProperties {

	private final UserCert userCert = new UserCert();

	public UserCert getUserCert() {
		return userCert;
	}

	/**
	 * How the key id of a certificate the external CA issued maps to a SessionLayer
	 * identity: see {@link KeyIdMapping}. Required before the user CA can move onto
	 * the external backend.
	 */
	public static class UserCert {

		/**
		 * Anchored ({@code ^...$}) pattern over the certificate's key id with exactly
		 * one capture group, the identity. For step-ca, whose OIDC provisioner puts the
		 * user's email in the key id, {@code ^([^@\s]+@corp\.example)$}; for an
		 * external Vault, the same shape as {@code sessionlayer.ca.vault.user-cert}.
		 */
		private String keyIdPattern;

		/** Prepended to the captured identity; empty by default. */
		private String identityPrefix = "";

		public String getKeyIdPattern() {
			return keyIdPattern;
		}

		public void setKeyIdPattern(String keyIdPattern) {
			this.keyIdPattern = keyIdPattern;
		}

		public String getIdentityPrefix() {
			return identityPrefix;
		}

		public void setIdentityPrefix(String identityPrefix) {
			this.identityPrefix = identityPrefix;
		}
	}

	/** Fails the application context on a pattern or prefix that cannot work. */
	@PostConstruct
	void validate() {
		KeyIdMapping.validate(KeyIdMapping.Source.EXTERNAL, userCert.keyIdPattern, userCert.identityPrefix);
	}
}
