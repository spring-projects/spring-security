/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.oauth2.resourceserver.opaquetokentimeoutsrestclient;

import java.time.Duration;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.security.oauth2.server.resource.introspection.RestClientOpaqueTokenIntrospector;
import org.springframework.web.client.RestClient;

@Configuration
public class RestClientOpaqueTokenIntrospectorConfiguration {

	// tag::restclient-simple[]
	@Bean
	public OpaqueTokenIntrospector introspector(String introspectionUri, String clientId, String clientSecret) {
		return RestClientOpaqueTokenIntrospector.withIntrospectionUri(introspectionUri)
				.clientId(clientId)
				.clientSecret(clientSecret)
				.build();
	}
	// end::restclient-simple[]

	// tag::restclient-timeouts[]
	@Bean
	public OpaqueTokenIntrospector introspectorWithTimeouts(String introspectionUri, String clientId,
			String clientSecret) {
		SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
		requestFactory.setConnectTimeout(Duration.ofSeconds(60));
		requestFactory.setReadTimeout(Duration.ofSeconds(60));
		RestClient restClient = RestClient.builder()
				.requestFactory(requestFactory)
				.defaultHeaders((headers) -> headers.setBasicAuth(clientId, clientSecret))
				.build();
		return new RestClientOpaqueTokenIntrospector(introspectionUri, restClient);
	}
	// end::restclient-timeouts[]

}
