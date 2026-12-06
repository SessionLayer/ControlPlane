package io.sessionlayer.controlplane.web;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerResponse;

@Configuration(proxyBeanMethods = false)
class OAuthEndpointConfiguration {

	@Bean
	RouterFunction<ServerResponse> oauthEndpoints(OAuthTokenEndpoint endpoint) {
		return RouterFunctions.route().POST(OAuthTokenEndpoint.TOKEN_PATH, endpoint::token)
				.GET(OAuthTokenEndpoint.METADATA_PATH, endpoint::metadata).build();
	}
}
