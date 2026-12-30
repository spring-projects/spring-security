/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.oauth2.resourceserver.jwtgrantedauthoritiescomposite

import org.assertj.core.api.Assertions.assertThat
import org.assertj.core.api.Assertions.tuple
import org.junit.jupiter.api.Test
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.oauth2.jwt.TestJwts
import org.springframework.security.oauth2.server.resource.authentication.DelegatingJwtGrantedAuthoritiesConverter
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter

class DelegatingJwtGrantedAuthoritiesConverterTests {

	@Test
	fun convertWhenTokenHasMultipleClaimsThenAuthoritiesFromBothClaims() {
		// @formatter:off
		val jwt = TestJwts.jwt()
				.claim("scp", listOf("read", "write"))
				.claim("roles", listOf("admin"))
				.build()
		// @formatter:on
		// tag::two-locations[]
		val scopesConverter = JwtGrantedAuthoritiesConverter()

		val rolesConverter = JwtGrantedAuthoritiesConverter()
		rolesConverter.setAuthoritiesClaimName("roles")
		rolesConverter.setAuthorityPrefix("ROLE_")

		val converter = DelegatingJwtGrantedAuthoritiesConverter(scopesConverter, rolesConverter)
		val authorities = converter.convert(jwt)
		// end::two-locations[]
		assertThat(authorities).extracting(GrantedAuthority::getAuthority)
				.containsExactlyInAnyOrder(tuple("SCOPE_read"), tuple("SCOPE_write"), tuple("ROLE_admin"))
	}

}
