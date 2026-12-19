/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.authentication.customizegenerateconsumetoken;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.ott.OneTimeTokenService;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;

// tag::config[]
@Configuration
@EnableWebSecurity
public class OneTimeTokenServiceBeanSecurityConfig {

	@Bean
	public SecurityFilterChain filterChain(HttpSecurity http) {
		http
				// ...
				.formLogin(Customizer.withDefaults())
				.oneTimeTokenLogin(Customizer.withDefaults());
		return http.build();
	}

	@Bean
	public OneTimeTokenService oneTimeTokenService() {
		return new MyCustomOneTimeTokenService();
	}

}
// end::config[]