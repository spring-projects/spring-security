/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.reactive.authentication.disablingdefaultsubmitpage;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;

// tag::config[]
@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {

	@Bean
	public SecurityWebFilterChain filterChain(ServerHttpSecurity http) {
		http
			.authorizeExchange((authorize) -> authorize
				.pathMatchers("/my-ott-submit").permitAll()
				.anyExchange().authenticated()
			)
			.formLogin(Customizer.withDefaults())
			.oneTimeTokenLogin((ott) -> ott
				.showDefaultSubmitPage(false)
			);
		return http.build();
	}

}
// end::config[]