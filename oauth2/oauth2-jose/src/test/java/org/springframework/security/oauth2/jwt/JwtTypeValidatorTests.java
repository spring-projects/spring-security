/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.jwt;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class JwtTypeValidatorTests {

	@Test
	void constructorWhenJwtThenRequiresJwtOrEmpty() {
		Jwt.Builder jwt = TestJwts.jwt();
		JwtTypeValidator validator = JwtTypeValidator.jwt();
		assertThat(validator.validate(jwt.build()).hasErrors()).isFalse();
		jwt.header(JoseHeaderNames.TYP, "JWT");
		assertThat(validator.validate(jwt.build()).hasErrors()).isFalse();
		jwt.header(JoseHeaderNames.TYP, "at+jwt");
		assertThat(validator.validate(jwt.build()).hasErrors()).isTrue();
	}

	@Test
	void constructorWhenCustomThenEnforces() {
		Jwt.Builder jwt = TestJwts.jwt();
		JwtTypeValidator validator = new JwtTypeValidator("JOSE");
		assertThat(validator.validate(jwt.build()).hasErrors()).isTrue();
		jwt.header(JoseHeaderNames.TYP, "JWT");
		assertThat(validator.validate(jwt.build()).hasErrors()).isTrue();
		jwt.header(JoseHeaderNames.TYP, "JOSE");
		assertThat(validator.validate(jwt.build()).hasErrors()).isFalse();
	}

	@Test
	void validateWhenTypHeaderHasDifferentCaseThenSuccess() {
		Jwt.Builder jwt = TestJwts.jwt();
		JwtTypeValidator validator = new JwtTypeValidator("at+jwt");
		jwt.header(JoseHeaderNames.TYP, "AT+JWT");
		assertThat(validator.validate(jwt.build()).hasErrors()).isFalse();
	}

}
