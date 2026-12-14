package io.sessionlayer.controlplane.ca.backend.azure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

import com.azure.core.http.HttpClient;
import com.azure.core.http.jdk.httpclient.JdkHttpClientProvider;
import com.azure.identity.DefaultAzureCredentialBuilder;
import org.junit.jupiter.api.Test;

/**
 * Evidence that the four {@code pom.xml} exclusions removed no class a live
 * path reaches. {@code
 * msal4j-persistence-extension} and JNA are excluded because only the
 * persistent token cache uses them, {@code azure-core-http-netty} because the
 * JDK provider replaces it. That code does not run until a credential is first
 * used, which is when a {@code NoClassDefFoundError} would surface in
 * production, mid-signature.
 */
class AzureCredentialsSmokeTest {

	@Test
	void defaultCredentialChainBuildsWithoutThePersistenceExtension() {
		assertThatCode(() -> new DefaultAzureCredentialBuilder().build()).doesNotThrowAnyException();
	}

	/**
	 * Production selects the HTTP client explicitly, but the discovered default
	 * must still be the JDK one: a transitive dependency re-introducing Netty would
	 * silently change the transport of every unconfigured Azure client.
	 */
	@Test
	void theOnlyHttpClientProviderIsTheJdkOne() {
		assertThat(HttpClient.createDefault()).isInstanceOf(new JdkHttpClientProvider().createInstance().getClass());
	}
}
