/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.jwt;

import java.util.Collection;

import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.util.Assert;

/**
 * Validates that the "aud" claim in a {@link Jwt} matches a configured value.
 *
 * @author Vedran Pavic
 * @since 6.5
 */
public final class JwtAudienceValidator implements OAuth2TokenValidator<Jwt> {

	private final JwtClaimValidator<Collection<String>> validator;

	/**
	 * Constructs a {@link JwtAudienceValidator} using the provided parameters.
	 * @param audience - The audience that each {@link Jwt} should have.
	 */
	public JwtAudienceValidator(String audience) {
		Assert.notNull(audience, "audience cannot be null");
		this.validator = new JwtClaimValidator<>(JwtClaimNames.AUD,
				(claimValue) -> (claimValue != null) && claimValue.contains(audience));
	}

	@Override
	public OAuth2TokenValidatorResult validate(Jwt token) {
		Assert.notNull(token, "token cannot be null");
		return this.validator.validate(token);
	}

}
