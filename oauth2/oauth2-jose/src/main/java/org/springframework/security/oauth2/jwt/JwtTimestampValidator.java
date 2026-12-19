/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.jwt;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;

import org.apache.commons.logging.Log;
import org.apache.commons.logging.LogFactory;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.util.Assert;
import org.springframework.util.ObjectUtils;

/**
 * An implementation of {@link OAuth2TokenValidator} for verifying claims in a Jwt-based
 * access token.
 *
 * <p>
 * Because clocks can differ between the Jwt source, say the Authorization Server, and its
 * destination, say the Resource Server, there is a default clock leeway exercised when
 * deciding if the current time is within the Jwt's specified operating window
 *
 * @author Josh Cummings
 * @since 5.1
 * @see Jwt
 * @see OAuth2TokenValidator
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc7519">JSON Web Token
 * (JWT)</a>
 */
public final class JwtTimestampValidator implements OAuth2TokenValidator<Jwt> {

	private final Log logger = LogFactory.getLog(getClass());

	private static final Duration DEFAULT_MAX_CLOCK_SKEW = Duration.of(60, ChronoUnit.SECONDS);

	private final Duration clockSkew;

	private boolean allowEmptyExpiryClaim = true;

	private boolean allowEmptyNotBeforeClaim = true;

	private Clock clock = Clock.systemUTC();

	/**
	 * A basic instance with no custom verification and the default max clock skew.
	 */
	public JwtTimestampValidator() {
		this(DEFAULT_MAX_CLOCK_SKEW);
	}

	public JwtTimestampValidator(Duration clockSkew) {
		Assert.notNull(clockSkew, "clockSkew cannot be null");
		this.clockSkew = clockSkew;
	}

	/**
	 * Whether to allow the {@code exp} header to be empty. The default value is
	 * {@code true}
	 *
	 * @since 7.0
	 */
	public void setAllowEmptyExpiryClaim(boolean allowEmptyExpiryClaim) {
		this.allowEmptyExpiryClaim = allowEmptyExpiryClaim;
	}

	/**
	 * Whether to allow the {@code nbf} header to be empty. The default value is
	 * {@code true}
	 *
	 * @since 7.0
	 */
	public void setAllowEmptyNotBeforeClaim(boolean allowEmptyNotBeforeClaim) {
		this.allowEmptyNotBeforeClaim = allowEmptyNotBeforeClaim;
	}

	@Override
	public OAuth2TokenValidatorResult validate(Jwt jwt) {
		Assert.notNull(jwt, "jwt cannot be null");
		Instant expiry = jwt.getExpiresAt();
		if (!this.allowEmptyExpiryClaim && ObjectUtils.isEmpty(expiry)) {
			return createOAuth2Error("exp is required");
		}
		if (expiry != null) {
			if (Instant.now(this.clock).minus(this.clockSkew).isAfter(expiry)) {
				return createOAuth2Error(String.format("Jwt expired at %s", jwt.getExpiresAt()));
			}
		}
		Instant notBefore = jwt.getNotBefore();
		if (!this.allowEmptyNotBeforeClaim && ObjectUtils.isEmpty(notBefore)) {
			return createOAuth2Error("nbf is required");
		}
		if (notBefore != null) {
			if (Instant.now(this.clock).plus(this.clockSkew).isBefore(notBefore)) {
				return createOAuth2Error(String.format("Jwt used before %s", jwt.getNotBefore()));
			}
		}
		return OAuth2TokenValidatorResult.success();
	}

	private OAuth2TokenValidatorResult createOAuth2Error(String reason) {
		this.logger.debug(reason);
		return OAuth2TokenValidatorResult.failure(new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN, reason,
				"https://tools.ietf.org/html/rfc6750#section-3.1"));
	}

	/**
	 * Use this {@link Clock} with {@link Instant#now()} for assessing timestamp validity.
	 * @param clock
	 */
	public void setClock(Clock clock) {
		Assert.notNull(clock, "clock cannot be null");
		this.clock = clock;
	}

}
