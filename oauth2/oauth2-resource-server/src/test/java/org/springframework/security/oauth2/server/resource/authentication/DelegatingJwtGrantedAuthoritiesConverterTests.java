/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.resource.authentication;

import java.util.Collection;
import java.util.LinkedHashSet;

import org.junit.jupiter.api.Test;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.TestJwts;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for verifying {@link DelegatingJwtGrantedAuthoritiesConverter}
 *
 * @author Laszlo Stahorszki
 * @author Josh Cummings
 */
public class DelegatingJwtGrantedAuthoritiesConverterTests {

	@Test
	public void convertWhenNoConvertersThenNoAuthorities() {
		DelegatingJwtGrantedAuthoritiesConverter converter = new DelegatingJwtGrantedAuthoritiesConverter();
		Jwt jwt = TestJwts.jwt().build();
		assertThat(converter.convert(jwt)).isEmpty();
	}

	@Test
	public void convertWhenConverterThenAuthorities() {
		DelegatingJwtGrantedAuthoritiesConverter converter = new DelegatingJwtGrantedAuthoritiesConverter(
				((jwt) -> AuthorityUtils.createAuthorityList("one")));
		Jwt jwt = TestJwts.jwt().build();
		Collection<GrantedAuthority> authorities = converter.convert(jwt);
		assertThat(authorityListToOrderedSet(authorities)).containsExactly("one");
	}

	@Test
	public void convertWhenMultipleConvertersThenDuplicatesRemoved() {
		Converter<Jwt, Collection<GrantedAuthority>> one = (jwt) -> AuthorityUtils.createAuthorityList("one", "two");
		Converter<Jwt, Collection<GrantedAuthority>> two = (jwt) -> AuthorityUtils.createAuthorityList("one", "three");
		DelegatingJwtGrantedAuthoritiesConverter composite = new DelegatingJwtGrantedAuthoritiesConverter(one, two);
		Jwt jwt = TestJwts.jwt().build();
		Collection<GrantedAuthority> authorities = composite.convert(jwt);
		assertThat(authorityListToOrderedSet(authorities)).containsExactly("one", "two", "three");
	}

	@Test
	public void constructorWhenAuthoritiesConverterIsNullThenIllegalArgumentException() {
		assertThatExceptionOfType(IllegalArgumentException.class)
			.isThrownBy(() -> new DelegatingJwtGrantedAuthoritiesConverter(
					(Collection<Converter<Jwt, Collection<GrantedAuthority>>>) null));
	}

	private Collection<String> authorityListToOrderedSet(Collection<GrantedAuthority> grantedAuthorities) {
		Collection<String> authorities = new LinkedHashSet<>(grantedAuthorities.size());
		for (GrantedAuthority authority : grantedAuthorities) {
			authorities.add(authority.getAuthority());
		}
		return authorities;
	}

}
