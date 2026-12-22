/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.jwt;

import java.util.List;

import org.junit.jupiter.api.Test;

import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link JwtAudienceValidator}.
 *
 * @author Vedran Pavic
 */
class JwtAudienceValidatorTests {

	private final JwtAudienceValidator validator = new JwtAudienceValidator("audience");

	@Test
	void givenJwtWithMatchingAudienceThenShouldValidate() {
		Jwt jwt = TestJwts.jwt().audience(List.of("audience")).build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result).isEqualTo(OAuth2TokenValidatorResult.success());
	}

	@Test
	void givenJwtWithoutMatchingAudienceThenShouldValidate() {
		Jwt jwt = TestJwts.jwt().audience(List.of("other")).build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
	}

	@Test
	void givenJwtWithoutAudienceThenShouldValidate() {
		Jwt jwt = TestJwts.jwt().audience(null).build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
	}

}
