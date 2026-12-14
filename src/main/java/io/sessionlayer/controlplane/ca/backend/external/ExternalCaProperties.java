package io.sessionlayer.controlplane.ca.backend.external;

import io.sessionlayer.controlplane.usercert.KeyIdMapping;
import jakarta.annotation.PostConstruct;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Trust-only external user CA settings ({@code sessionlayer.ca.external.*}).
 * Nothing is signed through or read from it, so the only settings map its
 * certificates' key ids to identities.
 */
@ConfigurationProperties(prefix = "sessionlayer.ca.external")
public class ExternalCaProperties {

	private final UserCert userCert = new UserCert();

	public UserCert getUserCert() {
		return userCert;
	}

	/**
	 * See {@link KeyIdMapping}. Required before the user CA can move onto the
	 * external backend.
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

	@PostConstruct
	void validate() {
		KeyIdMapping.validate(KeyIdMapping.Source.EXTERNAL, userCert.keyIdPattern, userCert.identityPrefix);
	}
}
