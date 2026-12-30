/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.resource.authentication;

import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

import org.junit.jupiter.api.Test;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.SecurityAssertions;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.core.OAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link JwtBearerTokenAuthenticationConverter}
 *
 * @author Josh Cummings
 */
public class JwtBearerTokenAuthenticationConverterTests {

	private final JwtBearerTokenAuthenticationConverter converter = new JwtBearerTokenAuthenticationConverter();

	@Test
	public void convertWhenJwtThenBearerTokenAuthentication() {
		// @formatter:off
		Jwt jwt = Jwt.withTokenValue("token-value")
				.claim("claim", "value")
				.header("header", "value")
				.build();
		// @formatter:on
		AbstractAuthenticationToken token = this.converter.convert(jwt);
		assertThat(token).isInstanceOf(BearerTokenAuthentication.class);
		BearerTokenAuthentication bearerToken = (BearerTokenAuthentication) token;
		assertThat(bearerToken.getToken().getTokenValue()).isEqualTo("token-value");
		assertThat(bearerToken.getTokenAttributes()).containsOnlyKeys("claim");
		assertThat(bearerToken.getAuthorities()).noneMatch(isScope());
	}

	@Test
	public void convertWhenJwtWithScopeAttributeThenBearerTokenAuthentication() {
		// @formatter:off
		Jwt jwt = Jwt.withTokenValue("token-value")
				.claim("scope", "message:read message:write")
				.header("header", "value")
				.build();
		// @formatter:on
		AbstractAuthenticationToken token = this.converter.convert(jwt);
		assertThat(token).isInstanceOf(BearerTokenAuthentication.class);
		BearerTokenAuthentication bearerToken = (BearerTokenAuthentication) token;
		SecurityAssertions.assertThat(bearerToken).hasAuthorities("SCOPE_message:read", "SCOPE_message:write");
	}

	@Test
	public void convertWhenJwtWithScpAttributeThenBearerTokenAuthentication() {
		// @formatter:off
		Jwt jwt = Jwt.withTokenValue("token-value")
				.claim("scp", Arrays.asList("message:read", "message:write"))
				.header("header", "value")
				.build();
		// @formatter:on
		AbstractAuthenticationToken token = this.converter.convert(jwt);
		assertThat(token).isInstanceOf(BearerTokenAuthentication.class);
		BearerTokenAuthentication bearerToken = (BearerTokenAuthentication) token;
		SecurityAssertions.assertThat(bearerToken).hasAuthorities("SCOPE_message:read", "SCOPE_message:write");
	}

	@Test
	public void convertWhenJwtPrincipalConverterSetThenCustomPrincipalUsed() {
		OAuth2AuthenticatedPrincipal customPrincipal = new DefaultOAuth2AuthenticatedPrincipal("custom-name",
				Map.of("claim", "value"), List.of());
		this.converter.setJwtPrincipalConverter((jwt) -> customPrincipal);
		// @formatter:off
		Jwt jwt = Jwt.withTokenValue("token-value")
				.claim("claim", "value")
				.header("header", "value")
				.build();
		// @formatter:on
		AbstractAuthenticationToken token = this.converter.convert(jwt);
		assertThat(token).isInstanceOf(BearerTokenAuthentication.class);
		BearerTokenAuthentication bearerToken = (BearerTokenAuthentication) token;
		assertThat(bearerToken.getName()).isEqualTo("custom-name");
	}

	static Predicate<GrantedAuthority> isScope() {
		return (a) -> a.getAuthority().startsWith("SCOPE_");
	}

}
