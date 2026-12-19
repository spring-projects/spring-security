/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.core.userdetails;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.userdetails.ReactiveUserDetailsService;
import org.springframework.security.util.InMemoryResource;
import org.springframework.test.context.junit.jupiter.SpringExtension;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 * @since 5.0
 */
@ExtendWith(SpringExtension.class)
public class ReactiveUserDetailsServiceResourceFactoryBeanPropertiesResourceITests {

	@Autowired
	ReactiveUserDetailsService users;

	@Test
	public void loadUserByUsernameWhenUserFoundThenNotNull() {
		assertThat(this.users.findByUsername("user").block()).isNotNull();
	}

	@Configuration
	static class Config {

		@Bean
		ReactiveUserDetailsServiceResourceFactoryBean userDetailsService() {
			return ReactiveUserDetailsServiceResourceFactoryBean
				.fromResource(new InMemoryResource("user=password,ROLE_USER"));
		}

	}

}
