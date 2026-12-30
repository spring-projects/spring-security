/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.oauth2.resourceserver.customuserdetailsservice;

import org.junit.jupiter.api.Test;

import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.TestJwts;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;

import static org.assertj.core.api.Assertions.assertThat;

class UserDetailsJwtPrincipalConverterTests {

	@Test
	void convertWhenUserFoundThenPrincipalIsUserDetails() {
		UserDetailsService users = (username) -> User.withDefaultPasswordEncoder()
			.username(username)
			.password("password")
			.roles("USER")
			.build();
		UserDetailsJwtPrincipalConverter principalConverter = new UserDetailsJwtPrincipalConverter(users);
		JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
		converter.setJwtPrincipalConverter(principalConverter);
		Jwt jwt = TestJwts.jwt().subject("user").build();
		OAuth2AuthenticatedPrincipal principal = (OAuth2AuthenticatedPrincipal) converter.convert(jwt).getPrincipal();
		assertThat(principal.getName()).isEqualTo("user");
		assertThat(principal.getAttributes()).containsKey("sub");
	}

}
