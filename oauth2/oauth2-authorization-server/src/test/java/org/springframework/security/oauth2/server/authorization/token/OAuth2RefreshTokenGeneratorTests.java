/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.token;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

import org.junit.jupiter.api.Test;

import org.springframework.security.oauth2.core.OAuth2RefreshToken;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.TestRegisteredClients;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link OAuth2RefreshTokenGenerator}.
 *
 * @author Joe Grandja
 */
public class OAuth2RefreshTokenGeneratorTests {

	private final OAuth2RefreshTokenGenerator tokenGenerator = new OAuth2RefreshTokenGenerator();

	@Test
	public void setClockWhenNullThenThrowIllegalArgumentException() {
		assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> this.tokenGenerator.setClock(null))
			.withMessage("clock cannot be null");
	}

	@Test
	public void generateWhenUnsupportedTokenTypeThenReturnNull() {
		// @formatter:off
		OAuth2TokenContext tokenContext = DefaultOAuth2TokenContext.builder()
				.tokenType(OAuth2TokenType.ACCESS_TOKEN)
				.build();
		// @formatter:on

		assertThat(this.tokenGenerator.generate(tokenContext)).isNull();
	}

	@Test
	public void generateWhenRefreshTokenTypeThenReturnRefreshToken() {
		RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();

		// @formatter:off
		OAuth2TokenContext tokenContext = DefaultOAuth2TokenContext.builder()
				.registeredClient(registeredClient)
				.tokenType(OAuth2TokenType.REFRESH_TOKEN)
				.build();
		// @formatter:on

		Clock clock = Clock.offset(Clock.systemUTC(), Duration.ofMinutes(5));
		this.tokenGenerator.setClock(clock);

		OAuth2RefreshToken refreshToken = this.tokenGenerator.generate(tokenContext);
		assertThat(refreshToken).isNotNull();

		Instant issuedAt = clock.instant();
		Instant expiresAt = issuedAt
			.plus(tokenContext.getRegisteredClient().getTokenSettings().getRefreshTokenTimeToLive());
		assertThat(refreshToken.getIssuedAt()).isBetween(issuedAt.minusSeconds(1), issuedAt.plusSeconds(1));
		assertThat(refreshToken.getExpiresAt()).isBetween(expiresAt.minusSeconds(1), expiresAt.plusSeconds(1));
	}

}
