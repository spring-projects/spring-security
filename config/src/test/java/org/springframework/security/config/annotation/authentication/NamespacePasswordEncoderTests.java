/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.authentication;

import javax.sql.DataSource;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseBuilder;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseType;
import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.test.SpringTestContext;
import org.springframework.security.config.test.SpringTestContextExtension;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.response.SecurityMockMvcResultMatchers.authenticated;

/**
 * @author Rob Winch
 */
@ExtendWith(SpringTestContextExtension.class)
public class NamespacePasswordEncoderTests {

	public final SpringTestContext spring = new SpringTestContext(this);

	@Autowired
	private MockMvc mockMvc;

	@Test
	public void passwordEncoderRefWithInMemory() throws Exception {
		this.spring.register(PasswordEncoderWithInMemoryConfig.class).autowire();
		this.mockMvc.perform(formLogin()).andExpect(authenticated());
	}

	@Test
	public void passwordEncoderRefWithJdbc() throws Exception {
		this.spring.register(PasswordEncoderWithJdbcConfig.class).autowire();
		this.mockMvc.perform(formLogin()).andExpect(authenticated());
	}

	@Test
	public void passwordEncoderRefWithUserDetailsService() throws Exception {
		this.spring.register(PasswordEncoderWithUserDetailsServiceConfig.class).autowire();
		this.mockMvc.perform(formLogin()).andExpect(authenticated());
	}

	@Configuration
	@EnableWebSecurity
	static class PasswordEncoderWithInMemoryConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
			// @formatter:off
			auth
				.inMemoryAuthentication()
				.withUser("user").password(encoder.encode("password")).roles("USER").and()
				.passwordEncoder(encoder);
			// @formatter:on
		}

	}

	@Configuration
	@EnableWebSecurity
	static class PasswordEncoderWithJdbcConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
			// @formatter:off
			auth
				.jdbcAuthentication()
				.withDefaultSchema()
				.dataSource(dataSource())
				.withUser("user").password(encoder.encode("password")).roles("USER").and()
				.passwordEncoder(encoder);
			// @formatter:on
		}

		@Bean
		DataSource dataSource() {
			EmbeddedDatabaseBuilder builder = new EmbeddedDatabaseBuilder();
			return builder.setType(EmbeddedDatabaseType.HSQL).build();
		}

	}

	@Configuration
	@EnableWebSecurity
	static class PasswordEncoderWithUserDetailsServiceConfig {

		@Autowired
		void configure(AuthenticationManagerBuilder auth) throws Exception {
			BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
			// @formatter:off
			UserDetails user = User.withUsername("user")
				.passwordEncoder(encoder::encode)
				.password("password")
				.roles("USER")
				.build();
			// @formatter:on
			InMemoryUserDetailsManager uds = new InMemoryUserDetailsManager(user);
			// @formatter:off
			auth
				.userDetailsService(uds)
				.passwordEncoder(encoder);
			// @formatter:on
		}

		@Bean
		DataSource dataSource() {
			EmbeddedDatabaseBuilder builder = new EmbeddedDatabaseBuilder();
			return builder.setType(EmbeddedDatabaseType.HSQL).build();
		}

	}

}
