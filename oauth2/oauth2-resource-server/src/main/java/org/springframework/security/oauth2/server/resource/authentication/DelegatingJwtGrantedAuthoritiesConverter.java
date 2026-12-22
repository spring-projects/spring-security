/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.resource.authentication;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashSet;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.util.Assert;

/**
 * A {@link Jwt} to {@link GrantedAuthority} {@link Converter} that is a composite of
 * converters.
 *
 * <p>
 * This is handy when needing to read authorities from multiple locations in a JWT; each
 * underlying converter is called in series and the results are aggregated into a single
 * collection of authorities.
 *
 * <p>
 * For example, you might have a claim called "scope" and another called "roles". With
 * {@link DelegatingJwtGrantedAuthoritiesConverter}, you can do:
 *
 * <code>
 *   JwtGrantedAuthoritiesConverter scopes = new JwtGrantedAuthoritiesConverter();
 *   JwtGrantedAuthoritiesConverter roles = new JwtGrantedAUthoritiesConverter();
 *   roles.setAuthoritiesClaimName("roles");
 *   roles.setAuthorityPrefix("ROLE_");
 *   return new DelegatingJwtGrantedAuthoritiesConverter(scopes, roles);
 * </code>
 *
 * @author Laszlo Stahorszki
 * @author Josh Cummings
 * @since 5.5
 * @see org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter
 */
public class DelegatingJwtGrantedAuthoritiesConverter implements Converter<Jwt, Collection<GrantedAuthority>> {

	private final Collection<Converter<Jwt, Collection<GrantedAuthority>>> authoritiesConverters;

	/**
	 * Constructs a {@link DelegatingJwtGrantedAuthoritiesConverter} using the provided
	 * {@link Collection} of {@link Converter}s.
	 * @param authoritiesConverters the {@link Collection} of {@link Converter}s to use
	 */
	public DelegatingJwtGrantedAuthoritiesConverter(
			Collection<Converter<Jwt, Collection<GrantedAuthority>>> authoritiesConverters) {
		Assert.notNull(authoritiesConverters, "authoritiesConverters cannot be null");
		this.authoritiesConverters = new ArrayList<>(authoritiesConverters);
	}

	/**
	 * Constructs a {@link DelegatingJwtGrantedAuthoritiesConverter} using the provided
	 * array of {@link Converter}s.
	 * @param authoritiesConverters the array of {@link Converter}s to use
	 */
	@SafeVarargs
	public DelegatingJwtGrantedAuthoritiesConverter(
			Converter<Jwt, Collection<GrantedAuthority>>... authoritiesConverters) {
		this(Arrays.asList(authoritiesConverters));
	}

	/**
	 * Extract {@link GrantedAuthority}s from the given {@link Jwt}.
	 * <p>
	 * The authorities are extracted from each delegated {@link Converter} one at a time.
	 * For each converter, its authorities are added in order, with duplicates removed.
	 * @param jwt The {@link Jwt} token
	 * @return The {@link GrantedAuthority authorities} read from the token scopes
	 */
	@Override
	public Collection<GrantedAuthority> convert(Jwt jwt) {
		Collection<GrantedAuthority> result = new LinkedHashSet<>();

		for (Converter<Jwt, Collection<GrantedAuthority>> authoritiesConverter : this.authoritiesConverters) {
			Collection<GrantedAuthority> authorities = authoritiesConverter.convert(jwt);
			if (authorities != null) {
				result.addAll(authorities);
			}
		}

		return result;
	}

}
