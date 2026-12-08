package io.sessionlayer.controlplane.gateway;

import jakarta.annotation.PostConstruct;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * The ProxyJump host-certificate path ({@code sessionlayer.proxy-jump.*}). A
 * host certificate is signed only against a hop decision, for the node's
 * registered name and the aliases these suffixes make of it.
 */
@ConfigurationProperties(prefix = "sessionlayer.proxy-jump")
public class ProxyJumpProperties {

	static final Duration MAX_HOP_WINDOW = Duration.ofSeconds(60);
	static final int MAX_SUFFIXES = 16;

	private static final String PREFIX = "sessionlayer.proxy-jump.";
	private static final Pattern LABEL = Pattern.compile("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");

	/**
	 * DNS suffixes the clients dial nodes under, such as {@code ssh.corp.example}
	 * for {@code web-01.ssh.corp.example}. A host certificate certifies the node's
	 * registered name and {@code <name>.<suffix>} for each; a name under no suffix
	 * here is never certified. Lowercase, without a leading dot or a wildcard.
	 */
	private List<String> hostCertDnsSuffixes = List.of();

	/**
	 * How long an allowed hop decision can be used for its one host certificate.
	 * The Gateway asks for the certificate as soon as the hop is allowed, so a few
	 * seconds is enough; at most a minute.
	 */
	private Duration hopWindow = Duration.ofSeconds(10);

	public List<String> getHostCertDnsSuffixes() {
		return hostCertDnsSuffixes;
	}

	public void setHostCertDnsSuffixes(List<String> hostCertDnsSuffixes) {
		this.hostCertDnsSuffixes = hostCertDnsSuffixes == null ? List.of() : List.copyOf(hostCertDnsSuffixes);
	}

	public Duration getHopWindow() {
		return hopWindow;
	}

	public void setHopWindow(Duration hopWindow) {
		this.hopWindow = hopWindow;
	}

	/** Refuses a window or suffix that cannot work, at startup. */
	@PostConstruct
	void validate() {
		if (hopWindow == null || hopWindow.compareTo(Duration.ofSeconds(1)) < 0
				|| hopWindow.compareTo(MAX_HOP_WINDOW) > 0) {
			throw new IllegalStateException(
					PREFIX + "hop-window must be between 1s and " + MAX_HOP_WINDOW.toSeconds() + "s");
		}
		if (hostCertDnsSuffixes.size() > MAX_SUFFIXES) {
			throw new IllegalStateException(
					PREFIX + "host-cert-dns-suffixes may list at most " + MAX_SUFFIXES + " suffixes");
		}
		Set<String> seen = new HashSet<>();
		for (String suffix : hostCertDnsSuffixes) {
			requireSuffix(suffix);
			if (!seen.add(suffix)) {
				throw new IllegalStateException(PREFIX + "host-cert-dns-suffixes lists '" + suffix + "' twice");
			}
		}
	}

	private static void requireSuffix(String suffix) {
		String property = PREFIX + "host-cert-dns-suffixes";
		if (suffix == null || suffix.isEmpty() || suffix.length() > 200) {
			throw new IllegalStateException(property + " entries must be DNS names of 1 to 200 characters");
		}
		if (!suffix.equals(suffix.toLowerCase(Locale.ROOT))) {
			throw new IllegalStateException(
					property + " entries must be lowercase, as '" + printable(suffix.toLowerCase(Locale.ROOT)) + "'");
		}
		for (String label : suffix.split("\\.", -1)) {
			if (!LABEL.matcher(label).matches()) {
				throw new IllegalStateException(property + " entry '" + printable(suffix) + "' is not a DNS name:"
						+ " letters, digits and hyphens in dot-separated labels, with no leading dot or wildcard");
			}
		}
	}

	private static String printable(String value) {
		return value.chars().allMatch(c -> c > 0x20 && c < 0x7f) ? value : "(not printable)";
	}
}
