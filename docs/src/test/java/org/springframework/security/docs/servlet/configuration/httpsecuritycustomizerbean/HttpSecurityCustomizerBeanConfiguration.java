/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.configuration.httpsecuritycustomizerbean;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.ThrowingCustomizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 *
 */
@EnableWebSecurity
@Configuration(proxyBeanMethods = false)
class HttpSecurityCustomizerBeanConfiguration {

	@Bean
	SecurityFilterChain springSecurity(HttpSecurity http) throws Exception {
		// @formatter:off
		http
			.authorizeHttpRequests((requests) -> requests
				.anyRequest().authenticated()
			);
		return http.build();
		// @formatter:on
	}

	// tag::httpSecurityCustomizer[]
	@Bean
	ThrowingCustomizer<HttpSecurity> httpSecurityCustomizer() {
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
