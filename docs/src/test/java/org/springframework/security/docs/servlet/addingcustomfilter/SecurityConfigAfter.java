/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.addingcustomfilter;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.AnonymousAuthenticationFilter;
import org.springframework.test.context.ContextConfiguration;

@Configuration
@ContextConfiguration(classes = { SecurityConfigAfter.class })
@EnableWebSecurity
public class SecurityConfigAfter {

	// tag::snippet[]
	@Bean
	public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
		http
			// ...
			.addFilterAfter(new TenantFilter(), AnonymousAuthenticationFilter.class); // <1>
		return http.build();
	}
	// end::snippet[]

}
