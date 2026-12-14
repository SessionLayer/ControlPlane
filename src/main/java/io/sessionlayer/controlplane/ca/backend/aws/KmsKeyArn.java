package io.sessionlayer.controlplane.ca.backend.aws;

import java.util.regex.Pattern;

/**
 * A parsed, validated {@code ca_config.key_reference} for the {@code aws_kms}
 * backend: {@code arn:<partition>:kms:<region>:<account-id>:key/<key-id>}.
 * Parsing is pure (no network), so the security properties are testable without
 * KMS:
 *
 * <ul>
 * <li><b>Pinned.</b> Only a key ARN is accepted; an <b>alias</b>, in ARN form
 * or bare, is refused: {@code kms:UpdateAlias} repoints it with nothing visible
 * to SessionLayer, so the CA would start signing with a key no node's
 * {@code TrustedUserCAKeys} holds. Asymmetric KMS keys never rotate, so a key
 * ARN is itself the pinned version.</li>
 * <li><b>Full ARN required.</b> A bare key id carries no partition, region or
 * account to apply the anchor to, and would resolve against whatever the
 * process is pointed at.</li>
 * <li><b>Allow-listed anchor.</b> Partition, region and account id must equal
 * the configured {@code sessionlayer.ca.aws.*} values, so a {@code ca_config}
 * row written via a compromised database cannot redirect signing elsewhere: the
 * anchor lives in process configuration.</li>
 * <li><b>Allow-listed key-id characters.</b> The key id must match one of the
 * two shapes KMS issues, so nothing else can hide in a string that is persisted
 * and rendered in audit diffs.</li>
 * </ul>
 */
public final class KmsKeyArn {

	private static final String KEY_RESOURCE_PREFIX = "key/";

	private static final String ALIAS_RESOURCE_PREFIX = "alias/";

	private static final Pattern KEY_ID = Pattern
			.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32}");

	private static final Pattern REGION = Pattern.compile("[a-z0-9-]+");

	private static final Pattern ACCOUNT_ID = Pattern.compile("[0-9]{12}");

	private static final Pattern PARTITION = Pattern.compile("aws|aws-us-gov|aws-cn");

	private static final int ARN_FIELDS = 6;

	private final Anchor anchor;
	private final String keyId;

	private KmsKeyArn(Anchor anchor, String keyId) {
		this.anchor = anchor;
		this.keyId = keyId;
	}

	public record Anchor(String partition, String region, String accountId) {
		public Anchor {
			// AwsKmsProperties already refuses to start on bad values, so reaching here
			// means that guard was bypassed, not that a key_reference is bad.
			require(partition, PARTITION, "partition");
			require(region, REGION, "region");
			require(accountId, ACCOUNT_ID, "account-id");
		}

		/**
		 * The generated {@code toString()} would print the account id, undoing the
		 * redaction the rest of this class enforces if an anchor reaches a log, span or
		 * debugger; masked on the value, as in {@link KmsKeyArn#redacted()}.
		 */
		@Override
		public String toString() {
			return "Anchor[partition=" + partition + ", region=" + region + ", accountId=***]";
		}

		private static void require(String value, Pattern shape, String property) {
			if (value == null || !shape.matcher(value).matches()) {
				throw new IllegalStateException("sessionlayer.ca.aws." + property + " is not a usable value");
			}
		}
	}

	/**
	 * Every way a {@code key_reference} can fail validation. It carries two
	 * renderings because it is thrown where echoing the value is opposite in
	 * safety: on the write path it is the caller's own string and makes a
	 * {@code 422} useful; at sign time and rotation it comes out of
	 * {@code ca_config} and the message reaches the log, so there {@link #rule()}
	 * names the rule without the value.
	 */
	public static final class InvalidKeyReference extends RuntimeException {

		private final String rule;

		public InvalidKeyReference(String message, String rule) {
			super(message);
			this.rule = rule;
		}

		public String rule() {
			return rule;
		}
	}

	public static KmsKeyArn parse(String keyReference, Anchor anchor) {
		if (keyReference == null || keyReference.isBlank()) {
			throw new InvalidKeyReference("CA key_reference is empty", "it is empty");
		}
		if (keyReference.startsWith(ALIAS_RESOURCE_PREFIX)) {
			throw aliasRefused(keyReference);
		}
		String[] fields = keyReference.split(":", -1);
		if (fields.length != ARN_FIELDS || !"arn".equals(fields[0])) {
			throw new InvalidKeyReference("CA key_reference '" + keyReference
					+ "' is not a KMS key ARN - a bare key id or a partial reference carries no account, region or"
					+ " partition to check, so the full arn:<partition>:kms:<region>:<account-id>:key/<key-id> is"
					+ " required", "it is not a full KMS key ARN");
		}
		if (!"kms".equals(fields[2])) {
			throw new InvalidKeyReference(
					"CA key_reference '" + keyReference + "' names the '" + fields[2] + "' service, not 'kms'",
					"it names a service other than kms");
		}
		String resource = fields[5];
		if (resource.startsWith(ALIAS_RESOURCE_PREFIX)) {
			throw aliasRefused(keyReference);
		}
		if (!resource.startsWith(KEY_RESOURCE_PREFIX)) {
			throw new InvalidKeyReference(
					"CA key_reference '" + keyReference + "' resource is not of the form key/{key-id}",
					"its resource is not key/{key-id}");
		}
		String keyId = resource.substring(KEY_RESOURCE_PREFIX.length());
		if (!KEY_ID.matcher(keyId).matches()) {
			throw new InvalidKeyReference("CA key_reference '" + keyReference
					+ "' has an invalid key id - a KMS key id is a UUID or a multi-Region 'mrk-' id, and a value that"
					+ " merely occupies the key-id position is refused the same as one that is absent",
					"its key id is not a KMS key id");
		}
		requireAnchored(keyReference, anchor.partition(), fields[1], "partition");
		requireAnchored(keyReference, anchor.region(), fields[3], "region");
		requireAnchored(keyReference, anchor.accountId(), fields[4], "account-id");
		return new KmsKeyArn(anchor, keyId);
	}

	// Only the referenced value is echoed (the caller's own string), never the
	// configured one: naming both would let a 422 read out this deployment's AWS
	// account id.
	private static void requireAnchored(String keyReference, String configured, String referenced, String property) {
		if (!configured.equals(referenced)) {
			throw new InvalidKeyReference(
					"CA key_reference '" + keyReference + "' names " + property + " '" + referenced
							+ "', which is not the " + property
							+ " this Control Plane is configured to sign in - only the configured account, region and"
							+ " partition are permitted",
					"it names a " + property + " this Control Plane is not configured for");
		}
	}

	private static InvalidKeyReference aliasRefused(String keyReference) {
		return new InvalidKeyReference("CA key_reference '" + keyReference
				+ "' is a KMS alias - an alias can be repointed at a different key with no change visible here, which"
				+ " would silently swap the CA's signing key while every node still trusts the old public half. Use"
				+ " the key ARN.", "it is a KMS alias rather than a key ARN");
	}

	public String keyArn() {
		return "arn:" + anchor.partition() + ":kms:" + anchor.region() + ":" + anchor.accountId() + ":"
				+ KEY_RESOURCE_PREFIX + keyId;
	}

	public String keyId() {
		return keyId;
	}

	/**
	 * The ARN with the account id masked: the only form allowed in a log line, span
	 * attribute, metric tag or exception message. Signing failures are when the
	 * reference gets written somewhere readable, so the redaction lives on the
	 * value. It still identifies the key uniquely to anyone holding the account.
	 */
	public String redacted() {
		return "arn:" + anchor.partition() + ":kms:" + anchor.region() + ":***:" + KEY_RESOURCE_PREFIX + keyId;
	}
}
