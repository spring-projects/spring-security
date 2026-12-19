/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.integrations.corspreflightrequesthandler;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.cors.PreFlightRequestHandler;

@Configuration
@EnableWebSecurity
class CorsPreFlightRequestHandlerExample {

	@Bean
	PreFlightRequestHandler preFlightRequestHandler() {
		return (request, response) -> {
			// custom preflight handling (for example, write CORS headers or complete the response)
		};
	}

	@Bean
	SecurityFilterChain springSecurity(HttpSecurity http, PreFlightRequestHandler preFlightRequestHandler) {
		// tag::preflightRequestHandler[]
		http
			// ..
			.cors((cors) -> cors
				.preFlightRequestHandler(preFlightRequestHandler)
			);
		return http.build();
		// end::preflightRequestHandler[]
	}

}
