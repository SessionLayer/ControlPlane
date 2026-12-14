package io.sessionlayer.controlplane.ca.backend.aws;

import jakarta.annotation.PostConstruct;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.Duration;
import java.util.regex.Pattern;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * AWS KMS CA backend configuration ({@code sessionlayer.ca.aws.*}). Disabled by
 * default: an unconfigured deployment refuses every {@code aws_kms} CA through
 * {@link AwsKmsSignerFactory}'s absence, never silently local.
 *
 * <p>
 * There is no credential property: the SDK's {@code DefaultCredentialsProvider}
 * already spans IRSA, instance profile, environment and shared profile, so a
 * selector could only narrow it. No credential or key material belongs here.
 */
@ConfigurationProperties(prefix = "sessionlayer.ca.aws")
public class AwsKmsProperties {

	private static final Pattern REGION = Pattern.compile("[a-z0-9-]+");

	private static final Pattern ACCOUNT_ID = Pattern.compile("[0-9]{12}");

	private static final Pattern PARTITION = Pattern.compile("aws|aws-us-gov|aws-cn");

	private boolean enabled = false;

	private String region;

	private String accountId;

	private String partition = "aws";

	private String endpointOverride;

	private boolean allowEndpointOverride = false;

	private boolean allowInsecureEndpoint = false;

	// Every attempt must fit inside sessionlayer.ca.sign-timeout (SigningDeadline
	// checks at startup).
	private Duration timeout = Duration.ofSeconds(3);

	public boolean isEnabled() {
		return enabled;
	}

	public void setEnabled(boolean enabled) {
		this.enabled = enabled;
	}

	public String getRegion() {
		return region;
	}

	public void setRegion(String region) {
		this.region = region;
	}

	public String getAccountId() {
		return accountId;
	}

	public void setAccountId(String accountId) {
		this.accountId = accountId;
	}

	public String getPartition() {
		return partition;
	}

	public void setPartition(String partition) {
		this.partition = partition;
	}

	public String getEndpointOverride() {
		return endpointOverride;
	}

	public void setEndpointOverride(String endpointOverride) {
		this.endpointOverride = endpointOverride;
	}

	public boolean isAllowEndpointOverride() {
		return allowEndpointOverride;
	}

	public void setAllowEndpointOverride(boolean allowEndpointOverride) {
		this.allowEndpointOverride = allowEndpointOverride;
	}

	public boolean isAllowInsecureEndpoint() {
		return allowInsecureEndpoint;
	}

	public void setAllowInsecureEndpoint(boolean allowInsecureEndpoint) {
		this.allowInsecureEndpoint = allowInsecureEndpoint;
	}

	public Duration getTimeout() {
		return timeout;
	}

	public void setTimeout(Duration timeout) {
		this.timeout = timeout;
	}

	/**
	 * Fails startup on a region, account or partition that cannot anchor a key ARN,
	 * which would otherwise surface at the first signature. Pure string validation:
	 * no network or database access, so it cannot crash-loop startup.
	 */
	@PostConstruct
	void validate() {
		if (!enabled) {
			return;
		}
		requireShape(region, REGION, "region");
		requireShape(accountId, ACCOUNT_ID, "account-id");
		requireShape(partition, PARTITION, "partition");
		validateEndpointOverride();
	}

	private static void requireShape(String value, Pattern shape, String property) {
		String name = "sessionlayer.ca.aws." + property;
		if (value == null || value.isBlank()) {
			throw new IllegalStateException(name + " is required when sessionlayer.ca.aws.enabled=true");
		}
		if (!shape.matcher(value).matches()) {
			throw new IllegalStateException(name + " '" + value + "' is not a valid " + property);
		}
	}

	/**
	 * An override sends every KMS call to a host of the operator's choosing, so
	 * what is gated is whether one is set at all, not its scheme:
	 *
	 * <ul>
	 * <li>The <b>host</b> becomes the CA's trust root. The key pinned at adoption
	 * is read through the override and later signatures are verified against that
	 * pin, so an endpoint answering {@code GetPublicKey} and {@code Sign}
	 * consistently passes every check in {@link AwsKmsSigner}: pinning bounds a
	 * compromised KMS <i>response</i>, never a redirected <i>endpoint</i>.</li>
	 * <li>The <b>credentials</b> go with it. SigV4 sends the {@code Authorization}
	 * header and, under IRSA or an instance profile, a live
	 * {@code X-Amz-Security-Token} to whoever answers, so a redirect turns a
	 * configuration write into AWS credentials.</li>
	 * </ul>
	 *
	 * So an override requires {@code allow-endpoint-override=true}, and a plaintext
	 * one also {@code allow-insecure-endpoint=true}: like the dev KEK, the shortcut
	 * has to be asked for.
	 */
	private void validateEndpointOverride() {
		if (endpointOverride == null || endpointOverride.isBlank()) {
			return;
		}
		if (!allowEndpointOverride) {
			throw new IllegalStateException("sessionlayer.ca.aws.endpoint-override '" + endpointOverride
					+ "' redirects every KMS call, including the read that establishes the CA's pinned public key and"
					+ " the credentials SigV4 sends with it, so it requires"
					+ " sessionlayer.ca.aws.allow-endpoint-override=true (dev/test only). In production, leave it"
					+ " unset and let the region resolve the endpoint.");
		}
		URI uri;
		try {
			uri = new URI(endpointOverride);
		} catch (URISyntaxException e) {
			throw new IllegalStateException(
					"sessionlayer.ca.aws.endpoint-override '" + endpointOverride + "' is not a valid URI", e);
		}
		if (!uri.isAbsolute() || uri.getHost() == null || uri.getHost().isBlank()) {
			throw new IllegalStateException("sessionlayer.ca.aws.endpoint-override '" + endpointOverride
					+ "' must be an absolute URL with a host");
		}
		if ("https".equalsIgnoreCase(uri.getScheme())) {
			return;
		}
		if (!"http".equalsIgnoreCase(uri.getScheme()) || !allowInsecureEndpoint) {
			throw new IllegalStateException("sessionlayer.ca.aws.endpoint-override '" + endpointOverride
					+ "' must use https unless sessionlayer.ca.aws.allow-insecure-endpoint=true (dev/test only)");
		}
	}
}
