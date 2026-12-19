/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.authentication;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.test.SpringTestContext;
import org.springframework.security.config.test.SpringTestContextExtension;
import org.springframework.security.core.userdetails.PasswordEncodedUser;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;

/**
 * @author Rob Winch
 */
@ExtendWith(SpringTestContextExtension.class)
public class NamespaceAuthenticationProviderTests {

	public final SpringTestContext spring = new SpringTestContext(this);

	@Autowired
	private MockMvc mockMvc;

	@Test
	// authentication-provider@ref
	public void authenticationProviderRef() throws Exception {
		this.spring.register(AuthenticationProviderRefConfig.class).autowire();
		this.mockMvc.perform(formLogin()).andExpect(authenticated().withUsername("user"));
	}

	@Test
	// authentication-provider@user-service-ref
	public void authenticationProviderUserServiceRef() throws Exception {
		this.spring.register(AuthenticationProviderRefConfig.class).autowire();
		this.mockMvc.perform(formLogin()).andExpect(authenticated().withUsername("user"));
	}

	@Configuration
	@EnableWebSecurity
	static class AuthenticationProviderRefConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) {
			// @formatter:off
			auth
				.authenticationProvider(authenticationProvider());
			// @formatter:on
		}

		@Bean
		DaoAuthenticationProvider authenticationProvider() {
			return new DaoAuthenticationProvider(new InMemoryUserDetailsManager(PasswordEncodedUser.user()));
		}

	}

	@Configuration
	@EnableWebSecurity
	static class UserServiceRefConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			// @formatter:off
			auth
				.userDetailsService(userDetailsService());
			// @formatter:on
		}

		@Bean
		UserDetailsService userDetailsService() {
			return new InMemoryUserDetailsManager(PasswordEncodedUser.user());
		}

	}

}
