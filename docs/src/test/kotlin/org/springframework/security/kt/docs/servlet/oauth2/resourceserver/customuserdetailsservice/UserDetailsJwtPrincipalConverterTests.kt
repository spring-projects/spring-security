/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.oauth2.resourceserver.customuserdetailsservice

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.security.core.userdetails.User
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal
import org.springframework.security.oauth2.jwt.TestJwts
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter

class UserDetailsJwtPrincipalConverterTests {

	@Test
	fun convertWhenUserFoundThenPrincipalIsUserDetails() {
		@Suppress("DEPRECATION")
		val users = { username: String ->
			User.withDefaultPasswordEncoder()
				.username(username)
				.password("password")
				.roles("USER")
				.build()
		}
		val principalConverter = UserDetailsJwtPrincipalConverter(users)
		val converter = JwtAuthenticationConverter()
		converter.setJwtPrincipalConverter(principalConverter)
		val jwt = TestJwts.jwt().subject("user").build()
		val principal = converter.convert(jwt).principal as OAuth2AuthenticatedPrincipal
		assertThat(principal.name).isEqualTo("user")
		assertThat(principal.attributes).containsKey("sub")
	}

}
