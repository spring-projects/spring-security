/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.jwt;

import java.util.Collection;
import java.util.Objects;
import java.util.function.Predicate;

import org.junit.jupiter.api.Test;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link JwtClaimValidator}.
 *
 * @author Zeeshan Adnan
 */
public class JwtClaimValidatorTests {

	private static final Predicate<String> test = (claim) -> claim.equals("http://test");

	private final JwtClaimValidator<String> validator = new JwtClaimValidator<>(JwtClaimNames.ISS, test);

	@Test
	public void validateWhenClaimPassesTheTestThenReturnsSuccess() {
		Jwt jwt = TestJwts.jwt().claim(JwtClaimNames.ISS, "http://test").build();
		assertThat(this.validator.validate(jwt)).isEqualTo(OAuth2TokenValidatorResult.success());
	}

	@Test
	public void validateWhenClaimFailsTheTestThenReturnsFailure() {
		Jwt jwt = TestJwts.jwt().claim(JwtClaimNames.ISS, "http://abc").build();
		Collection<OAuth2Error> details = this.validator.validate(jwt).getErrors();
		assertThat(this.validator.validate(jwt).getErrors()).isNotEmpty();
		assertThat(details).allMatch((error) -> Objects.equals(error.getErrorCode(), OAuth2ErrorCodes.INVALID_TOKEN));
	}

	@Test
	public void validateWhenClaimIsMissingAndTestAcceptsNullThenReturnsSuccess() {
		JwtClaimValidator<String> validator = new JwtClaimValidator<>("loa", Objects::isNull);
		Jwt jwt = TestJwts.jwt().build();

		assertThat(validator.validate(jwt)).isEqualTo(OAuth2TokenValidatorResult.success());
	}

	@Test
	public void validateWhenClaimValueIsNullAndTestAcceptsNullThenReturnsSuccess() {
		JwtClaimValidator<String> validator = new JwtClaimValidator<>("loa", Objects::isNull);
		Jwt jwt = TestJwts.jwt().claim("loa", null).build();

		assertThat(validator.validate(jwt)).isEqualTo(OAuth2TokenValidatorResult.success());
	}

	@Test
	public void validateWhenClaimIsMissingAndTestRejectsNullThenReturnsFailure() {
		JwtClaimValidator<String> validator = new JwtClaimValidator<>("loa", Objects::nonNull);
		Jwt jwt = TestJwts.jwt().build();

		assertThat(validator.validate(jwt).getErrors()).extracting(OAuth2Error::getErrorCode)
			.containsExactly(OAuth2ErrorCodes.INVALID_TOKEN);
	}

	@Test
	public void validateWhenClaimValueIsNullAndTestRejectsNullThenReturnsFailure() {
		JwtClaimValidator<String> validator = new JwtClaimValidator<>("loa", Objects::nonNull);
		Jwt jwt = TestJwts.jwt().claim("loa", null).build();

		assertThat(validator.validate(jwt).getErrors()).extracting(OAuth2Error::getErrorCode)
			.containsExactly(OAuth2ErrorCodes.INVALID_TOKEN);
	}

	@Test
	public void validateWhenClaimIsNullThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new JwtClaimValidator<>(null, test));
	}

	@Test
	public void validateWhenTestIsNullThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new JwtClaimValidator<>(JwtClaimNames.ISS, null));
	}

	@Test
	public void validateWhenJwtIsNullThenThrowsIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.validator.validate(null));
	}

}
