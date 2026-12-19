/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.servlet.oauth2.resourceserver.jwtgrantedauthoritiescomposite;

import java.util.Arrays;
import java.util.Collection;

import org.junit.jupiter.api.Test;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.TestJwts;
import org.springframework.security.oauth2.server.resource.authentication.DelegatingJwtGrantedAuthoritiesConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;

import static org.assertj.core.api.Assertions.assertThat;

class DelegatingJwtGrantedAuthoritiesConverterTests {

	@Test
	public void convertWhenTokenHasMultipleClaimsThenAuthoritiesFromBothClaims() {
		// @formatter:off
		Jwt jwt = TestJwts.jwt()
				.claim("scp", Arrays.asList("read", "write"))
				.claim("roles", Arrays.asList("admin"))
				.build();
		// @formatter:on
		// tag::two-locations[]
		JwtGrantedAuthoritiesConverter scopesConverter = new JwtGrantedAuthoritiesConverter();

		JwtGrantedAuthoritiesConverter rolesConverter = new JwtGrantedAuthoritiesConverter();
		rolesConverter.setAuthoritiesClaimName("roles");
		rolesConverter.setAuthorityPrefix("ROLE_");

		DelegatingJwtGrantedAuthoritiesConverter converter =
				new DelegatingJwtGrantedAuthoritiesConverter(scopesConverter, rolesConverter);
		Collection<GrantedAuthority> authorities = converter.convert(jwt);
		// end::two-locations[]
		assertThat(authorities).extracting(GrantedAuthority::getAuthority)
				.containsExactlyInAnyOrder("SCOPE_read", "SCOPE_write", "ROLE_admin");
	}

}
