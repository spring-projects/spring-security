/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.authentication.tokenbasedremembermeservices;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.RememberMeAuthenticationProvider;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.web.authentication.RememberMeServices;
import org.springframework.security.web.authentication.rememberme.RememberMeAuthenticationFilter;
import org.springframework.security.web.authentication.rememberme.TokenBasedRememberMeServices;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

/**
 * Demonstrates default algorithm for remember me configuration.
 *
 * @author Ngoc Nhan
 */
@EnableWebMvc
@EnableWebSecurity
@Configuration(proxyBeanMethods = false)
public class DefaultAlgorithmRememberMeServicesConfiguration {

	// tag::snippet[]
	@Bean
	RememberMeServices rememberMeServices(UserDetailsService userDetailsService) {
		return new TokenBasedRememberMeServices("myKey", userDetailsService);
	}

	@Bean
	RememberMeAuthenticationFilter rememberMeFilter(AuthenticationManager authenticationManager,
			TokenBasedRememberMeServices rememberMeServices) {
		return new RememberMeAuthenticationFilter(authenticationManager, rememberMeServices);
	}

	@Bean
	RememberMeAuthenticationProvider rememberMeAuthenticationProvider() {
		return new RememberMeAuthenticationProvider("myKey");
	}
	// end::snippet[]

}
