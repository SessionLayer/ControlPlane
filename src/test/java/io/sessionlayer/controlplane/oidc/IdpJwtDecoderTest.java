package io.sessionlayer.controlplane.oidc;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.test.StepVerifier;

/**
 * The decoder reports every failure through the Mono it returns. One that
 * throws instead escapes a caller's {@code onErrorResume}: the back-channel
 * logout route answered 500 that way on a Control Plane without an issuer.
 */
class IdpJwtDecoderTest {

	@Test
	void withoutAnIssuerTheDecodeFailsItsMono() {
		OidcProperties properties = new OidcProperties();
		IdpJwtDecoder decoder = new IdpJwtDecoder(new OidcMetadataService(WebClient.builder(), properties), properties);

		StepVerifier.create(decoder.decode("not-a-jwt")).expectError(IllegalStateException.class).verify();
	}

	@Test
	void aDiscoveryThatThrowsFailsTheMono() {
		OidcMetadataService metadata = mock(OidcMetadataService.class);
		when(metadata.discovery()).thenThrow(new IllegalStateException("discovery failed"));
		IdpJwtDecoder decoder = new IdpJwtDecoder(metadata, new OidcProperties());

		StepVerifier.create(decoder.decode("not-a-jwt")).expectError(IllegalStateException.class).verify();
	}
}
