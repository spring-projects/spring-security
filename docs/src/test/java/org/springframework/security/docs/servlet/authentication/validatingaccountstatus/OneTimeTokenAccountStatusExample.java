/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.authentication.validatingaccountstatus;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AccountStatusUserDetailsChecker;
import org.springframework.security.authentication.ott.OneTimeTokenAuthenticationProvider;
import org.springframework.security.authentication.ott.OneTimeTokenService;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.SecurityFilterChain;

@EnableWebSecurity
@Configuration(proxyBeanMethods = false)
class OneTimeTokenAccountStatusExample {

	@Bean
	SecurityFilterChain filterChain(HttpSecurity http,
			OneTimeTokenAuthenticationProvider oneTimeTokenAuthenticationProvider) {
		// @formatter:off
		http
			// ...
			.formLogin(Customizer.withDefaults())
			.oneTimeTokenLogin((ott) -> ott
				.authenticationProvider(oneTimeTokenAuthenticationProvider)
			);
		// @formatter:on
		return http.build();
	}

	// tag::userDetailsChecker[]
	@Bean
	OneTimeTokenAuthenticationProvider oneTimeTokenAuthenticationProvider(OneTimeTokenService oneTimeTokenService,
			UserDetailsService userDetailsService) {
		OneTimeTokenAuthenticationProvider provider = new OneTimeTokenAuthenticationProvider(oneTimeTokenService,
				userDetailsService);
		provider.setUserDetailsChecker(new AccountStatusUserDetailsChecker());
		return provider;
	}
	// end::userDetailsChecker[]

}
