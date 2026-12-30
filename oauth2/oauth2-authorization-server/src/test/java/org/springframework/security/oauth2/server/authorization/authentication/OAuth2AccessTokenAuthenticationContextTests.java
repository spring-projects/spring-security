/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.authentication;

import org.junit.jupiter.api.Test;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.TestOAuth2Authorizations;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.TestRegisteredClients;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link OAuth2AccessTokenAuthenticationContext}
 *
 * @author Dmitriy Dubson
 */
public class OAuth2AccessTokenAuthenticationContextTests {

	private final RegisteredClient registeredClient = TestRegisteredClients.registeredClient().build();

	private final OAuth2Authorization authorization = TestOAuth2Authorizations.authorization(this.registeredClient)
		.build();

	private OAuth2ClientAuthenticationToken clientPrincipal = new OAuth2ClientAuthenticationToken(this.registeredClient,
			ClientAuthenticationMethod.CLIENT_SECRET_BASIC, this.registeredClient.getClientSecret());

	private final OAuth2AccessTokenAuthenticationToken accessTokenAuthenticationToken = new OAuth2AccessTokenAuthenticationToken(
			this.registeredClient, this.clientPrincipal, this.authorization.getAccessToken().getToken(),
			this.authorization.getRefreshToken().getToken());

	@Test
	public void withWhenAuthenticationNullThenThrowIllegalArgumentException() {
		assertThatExceptionOfType(IllegalArgumentException.class)
			.isThrownBy(() -> OAuth2AccessTokenAuthenticationContext.with(null))
			.withMessage("authentication cannot be null");
	}

	@Test
	public void setWhenValueNullThenThrowIllegalArgumentException() {
		OAuth2AccessTokenAuthenticationContext.Builder builder = OAuth2AccessTokenAuthenticationContext
			.with(this.accessTokenAuthenticationToken);

		assertThatExceptionOfType(IllegalArgumentException.class).isThrownBy(() -> builder.accessTokenResponse(null))
			.withMessage("value cannot be null");
	}

	@Test
	public void buildWhenAllValuesProvidedThenAllValuesAreSet() {
		OAuth2AccessTokenResponse.Builder accessTokenResponseBuilder = OAuth2AccessTokenResponse
			.withToken(this.accessTokenAuthenticationToken.getAccessToken().getTokenValue());
		OAuth2AccessTokenAuthenticationContext context = OAuth2AccessTokenAuthenticationContext
			.with(this.accessTokenAuthenticationToken)
			.accessTokenResponse(accessTokenResponseBuilder)
			.build();

		assertThat(context.<Authentication>getAuthentication()).isEqualTo(this.accessTokenAuthenticationToken);
		assertThat(context.getAccessTokenResponse()).isEqualTo(accessTokenResponseBuilder);
	}

}
