/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.resource.authentication;

import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;

import org.junit.jupiter.api.Test;

import org.springframework.expression.spel.standard.SpelExpression;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.TestJwts;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link ExpressionJwtGrantedAuthoritiesConverter}
 *
 * @author Thomas Darimont
 * @since 6.4
 */
public class ExpressionJwtGrantedAuthoritiesConverterTests {

	@Test
	public void convertWhenTokenHasCustomClaimNameExpressionThenCustomClaimNameAttributeIsTranslatedToAuthorities() {
		// @formatter:off
		Jwt jwt = TestJwts.jwt()
				.claim("nested", Collections.singletonMap("roles", Arrays.asList("role1", "role2")))
				.build();
		// @formatter:on
		SpelExpression expression = new SpelExpressionParser().parseRaw("[nested][roles]");
		ExpressionJwtGrantedAuthoritiesConverter jwtGrantedAuthoritiesConverter = new ExpressionJwtGrantedAuthoritiesConverter(
				expression);
		Collection<GrantedAuthority> authorities = jwtGrantedAuthoritiesConverter.convert(jwt);
		assertThat(authorities).containsExactly(new SimpleGrantedAuthority("SCOPE_role1"),
				new SimpleGrantedAuthority("SCOPE_role2"));
	}

	@Test
	public void convertToEmptyListWhenTokenClaimExpressionYieldsNull() {
		// @formatter:off
		Jwt jwt = TestJwts.jwt()
				.claim("nested", Collections.singletonMap("roles", null))
				.build();
		// @formatter:on
		SpelExpression expression = new SpelExpressionParser().parseRaw("[nested][roles]");
		ExpressionJwtGrantedAuthoritiesConverter jwtGrantedAuthoritiesConverter = new ExpressionJwtGrantedAuthoritiesConverter(
				expression);
		Collection<GrantedAuthority> authorities = jwtGrantedAuthoritiesConverter.convert(jwt);
		assertThat(authorities).isEmpty();
	}

	@Test
	public void convertWhenTokenHasCustomClaimNameExpressionThenCustomClaimNameAttributeIsTranslatedToAuthoritiesWithPrefix() {
		// @formatter:off
		Jwt jwt = TestJwts.jwt()
				.claim("nested", Collections.singletonMap("roles", Arrays.asList("role1", "role2")))
				.build();
		// @formatter:on
		SpelExpression expression = new SpelExpressionParser().parseRaw("[nested][roles]");
		ExpressionJwtGrantedAuthoritiesConverter jwtGrantedAuthoritiesConverter = new ExpressionJwtGrantedAuthoritiesConverter(
				expression);
		jwtGrantedAuthoritiesConverter.setAuthorityPrefix("CUSTOM_");
		Collection<GrantedAuthority> authorities = jwtGrantedAuthoritiesConverter.convert(jwt);
		assertThat(authorities).containsExactly(new SimpleGrantedAuthority("CUSTOM_role1"),
				new SimpleGrantedAuthority("CUSTOM_role2"));
	}

	@Test
	public void convertWhenTokenHasCustomInvalidClaimNameExpressionThenCustomClaimNameAttributeIsTranslatedToEmptyAuthorities() {
		// @formatter:off
		Jwt jwt = TestJwts.jwt()
				.claim("other", Collections.singletonMap("roles", Arrays.asList("role1", "role2")))
				.build();
		// @formatter:on
		SpelExpression expression = new SpelExpressionParser().parseRaw("[nested][roles]");
		ExpressionJwtGrantedAuthoritiesConverter jwtGrantedAuthoritiesConverter = new ExpressionJwtGrantedAuthoritiesConverter(
				expression);
		Collection<GrantedAuthority> authorities = jwtGrantedAuthoritiesConverter.convert(jwt);
		assertThat(authorities).isEmpty();
	}

}
