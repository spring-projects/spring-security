/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.oauth2.resourceserver.opaquetokentimeoutsrestclient

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.http.client.SimpleClientHttpRequestFactory
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector
import org.springframework.security.oauth2.server.resource.introspection.RestClientOpaqueTokenIntrospector
import org.springframework.web.client.RestClient
import java.time.Duration

@Configuration
open class RestClientOpaqueTokenIntrospectorConfiguration {

	// tag::restclient-simple[]
	@Bean
	open fun introspector(introspectionUri: String, clientId: String, clientSecret: String): OpaqueTokenIntrospector {
		return RestClientOpaqueTokenIntrospector.withIntrospectionUri(introspectionUri)
			.clientId(clientId)
			.clientSecret(clientSecret)
			.build()
	}
	// end::restclient-simple[]

	// tag::restclient-timeouts[]
	@Bean
	open fun introspectorWithTimeouts(
		introspectionUri: String,
		clientId: String,
		clientSecret: String
	): OpaqueTokenIntrospector {
		val requestFactory = SimpleClientHttpRequestFactory()
		requestFactory.setConnectTimeout(Duration.ofSeconds(60))
		requestFactory.setReadTimeout(Duration.ofSeconds(60))
		val restClient = RestClient.builder()
			.requestFactory(requestFactory)
			.defaultHeaders { headers -> headers.setBasicAuth(clientId, clientSecret) }
			.build()
		return RestClientOpaqueTokenIntrospector(introspectionUri, restClient)
	}
	// end::restclient-timeouts[]
}
