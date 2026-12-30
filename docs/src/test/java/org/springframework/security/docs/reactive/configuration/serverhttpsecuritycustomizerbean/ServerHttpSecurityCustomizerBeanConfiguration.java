/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.reactive.configuration.serverhttpsecuritycustomizerbean;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;

/**
 *
 */
@EnableWebFluxSecurity
@Configuration(proxyBeanMethods = false)
class ServerHttpSecurityCustomizerBeanConfiguration {

	@Bean
	SecurityWebFilterChain springSecurity(ServerHttpSecurity http) {
		// @formatter:off
		http
			.authorizeExchange((exchange) -> exchange
				.anyExchange().authenticated()
			);
		return http.build();
		// @formatter:on
	}

	// tag::httpSecurityCustomizer[]
	@Bean
	Customizer<ServerHttpSecurity> httpSecurityCustomizer() {
		// @formatter:off
		return (http) -> http
			.headers((headers) -> headers
				.contentSecurityPolicy((csp) -> csp
					// <1>
					.policyDirectives("object-src 'none'")
				)
			)
			// <2>
			.redirectToHttps(Customizer.withDefaults());
		// @formatter:on
	}
	// end::httpSecurityCustomizer[]

}
