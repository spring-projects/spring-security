/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.requestcachepreventsavedrequest;

import org.springframework.context.annotation.Bean;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.savedrequest.NullRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;

public class SecurityConfig {

	// tag::snippet[]
	@Bean
	SecurityFilterChain springSecurity(HttpSecurity http) throws Exception {
		RequestCache nullRequestCache = new NullRequestCache();
		http
				// ...
				.requestCache((cache) -> cache
						.requestCache(nullRequestCache)
				);
		return http.build();
	}
	// end::snippet[]

}
