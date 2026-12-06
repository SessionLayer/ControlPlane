package io.sessionlayer.controlplane.web;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class AuthPagesControllerTest {

	/**
	 * {@code __Host-} needs Secure, so it is used exactly when the page is https.
	 */
	@Test
	void theBindingCookieIsHostPrefixedOnHttps() {
		assertThat(AuthPagesController.isHttps("https://cp.example.com")).isTrue();
		assertThat(AuthPagesController.isHttps("HTTPS://cp.example.com")).isTrue();
		assertThat(AuthPagesController.isHttps("http://cp.example")).isFalse();
		assertThat(AuthPagesController.isHttps("")).isFalse();
		assertThat(AuthPagesController.isHttps(null)).isFalse();
		assertThat(AuthPagesController.bindingCookieName(true)).isEqualTo("__Host-sl_device_verify");
		assertThat(AuthPagesController.bindingCookieName(false)).isEqualTo("sl_device_verify");
	}

	@ParameterizedTest
	@CsvSource({"https://idp.example.com/authorize, https://idp.example.com",
			"HTTPS://IdP.Example.com:8443/oauth2/v1/authorize?x=1, https://IdP.Example.com:8443",
			"http://127.0.0.1:34147/authorize, http://127.0.0.1:34147",
			"'https://[2001:db8::1]/authorize', 'https://[2001:db8::1]'"})
	void theIdpOriginIsRebuiltFromItsParts(String endpoint, String origin) {
		assertThat(AuthPagesController.originOf(endpoint)).isEqualTo(origin);
	}

	/** Only a host name ever reaches the CSP header, never directive syntax. */
	@ParameterizedTest
	@ValueSource(strings = {"https://idp;script-src*/authorize", "javascript:alert(1)", "ftp://idp.example/authorize",
			"https:///authorize", "not a url", "https://idp_example/authorize", ""})
	void anythingElseIsNoOrigin(String endpoint) {
		assertThat(AuthPagesController.originOf(endpoint)).isNull();
	}
}
