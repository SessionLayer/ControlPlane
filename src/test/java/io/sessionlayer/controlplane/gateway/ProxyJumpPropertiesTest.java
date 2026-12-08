package io.sessionlayer.controlplane.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.List;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The suffixes decide which names a host certificate may carry besides the
 * node's registered one, so only plain DNS suffixes are accepted, and a hop
 * decision is usable for seconds, never minutes.
 */
class ProxyJumpPropertiesTest {

	private static ProxyJumpProperties with(List<String> suffixes, Duration window) {
		ProxyJumpProperties properties = new ProxyJumpProperties();
		properties.setHostCertDnsSuffixes(suffixes);
		properties.setHopWindow(window);
		return properties;
	}

	@Test
	void byDefaultNoAliasIsCertifiedAndAHopIsUsableForTenSeconds() {
		ProxyJumpProperties defaults = new ProxyJumpProperties();

		assertThatCode(defaults::validate).doesNotThrowAnyException();
		assertThat(defaults.getHostCertDnsSuffixes()).isEmpty();
		assertThat(defaults.getHopWindow()).isEqualTo(Duration.ofSeconds(10));
	}

	@Test
	void plainDnsSuffixesAreAccepted() {
		assertThatCode(with(List.of("ssh.corp.example", "nodes", "eu-1.prod.example"), Duration.ofSeconds(5))::validate)
				.doesNotThrowAnyException();
	}

	@ParameterizedTest
	@ValueSource(strings = {".ssh.corp.example", "*.corp.example", "ssh..corp", "ssh.corp.", "-ssh.corp", "ssh-.corp",
			"ssh corp", "ssh_corp.example", ""})
	void aSuffixThatIsNotAPlainDnsNameIsRefused(String suffix) {
		assertThatThrownBy(with(List.of(suffix), Duration.ofSeconds(10))::validate)
				.isInstanceOf(IllegalStateException.class)
				.hasMessageContaining("sessionlayer.proxy-jump.host-cert-dns-suffixes");
	}

	@Test
	void anUppercaseSuffixIsRefusedNamingTheLowercaseForm() {
		assertThatThrownBy(with(List.of("SSH.Corp.Example"), Duration.ofSeconds(10))::validate)
				.hasMessageContaining("'ssh.corp.example'");
	}

	@Test
	void aRepeatedOrOneTooManySuffixIsRefused() {
		assertThatThrownBy(with(List.of("a.example", "a.example"), Duration.ofSeconds(10))::validate)
				.hasMessageContaining("twice");
		List<String> many = IntStream.rangeClosed(0, ProxyJumpProperties.MAX_SUFFIXES).mapToObj(i -> "zone" + i)
				.toList();
		assertThatThrownBy(with(many, Duration.ofSeconds(10))::validate).hasMessageContaining("at most");
	}

	@ParameterizedTest
	@ValueSource(strings = {"PT0S", "PT0.5S", "PT61S", "PT5M", "-PT1S"})
	void aWindowOutsideOneSecondToAMinuteIsRefused(String window) {
		assertThatThrownBy(with(List.of(), Duration.parse(window))::validate)
				.hasMessageContaining("sessionlayer.proxy-jump.hop-window");
	}

	@Test
	void theWindowMayBeAnywhereFromOneSecondToAMinute() {
		assertThatCode(with(List.of(), Duration.ofSeconds(1))::validate).doesNotThrowAnyException();
		assertThatCode(with(List.of(), Duration.ofSeconds(60))::validate).doesNotThrowAnyException();
	}

	@Test
	void theCertificateNamesTheRegisteredNameFirstThenOneAliasPerSuffix() {
		assertThat(GatewayHostCertificateService.principalsFor("web-01", List.of()))
				.containsExactly("web-01");
		assertThat(GatewayHostCertificateService.principalsFor("web-01", List.of("ssh.corp.example", "nodes")))
				.containsExactly("web-01", "web-01.ssh.corp.example", "web-01.nodes");
	}
}
