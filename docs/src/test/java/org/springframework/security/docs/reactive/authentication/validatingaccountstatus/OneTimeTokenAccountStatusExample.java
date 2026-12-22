/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.reactive.authentication.validatingaccountstatus;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AccountStatusUserDetailsChecker;
import org.springframework.security.authentication.ott.reactive.OneTimeTokenReactiveAuthenticationManager;
import org.springframework.security.authentication.ott.reactive.ReactiveOneTimeTokenService;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.core.userdetails.ReactiveUserDetailsService;
import org.springframework.security.web.server.SecurityWebFilterChain;

@EnableWebFluxSecurity
@Configuration(proxyBeanMethods = false)
class OneTimeTokenAccountStatusExample {

	@Bean
	SecurityWebFilterChain filterChain(ServerHttpSecurity http,
			OneTimeTokenReactiveAuthenticationManager oneTimeTokenAuthenticationManager) {
		// @formatter:off
		http
			// ...
			.formLogin(Customizer.withDefaults())
			.oneTimeTokenLogin((ott) -> ott
				.authenticationManager(oneTimeTokenAuthenticationManager)
			);
		// @formatter:on
		return http.build();
	}

	// tag::userDetailsChecker[]
	@Bean
	OneTimeTokenReactiveAuthenticationManager oneTimeTokenAuthenticationManager(
			ReactiveOneTimeTokenService oneTimeTokenService, ReactiveUserDetailsService userDetailsService) {
		OneTimeTokenReactiveAuthenticationManager authenticationManager = new OneTimeTokenReactiveAuthenticationManager(
				oneTimeTokenService, userDetailsService);
		authenticationManager.setUserDetailsChecker(new AccountStatusUserDetailsChecker());
		return authenticationManager;
	}
	// end::userDetailsChecker[]

}
