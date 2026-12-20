/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.security.config.annotation.web.configurers.oauth2.client;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import org.springframework.security.oauth2.client.oidc.authentication.logout.LogoutTokenClaimNames;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.TestClientRegistrations;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

/**
 * Tests for {@link OidcBackChannelLogoutTokenValidator}
 */
public class OidcBackChannelLogoutTokenValidatorTests {

	private static final String BACK_CHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";

	private final ClientRegistration registration = TestClientRegistrations.clientRegistration().build();

	private final OidcBackChannelLogoutTokenValidator validator = new OidcBackChannelLogoutTokenValidator(
			this.registration);

	@Test
	void validateWhenLogoutTokenValidThenNoErrors() {
		OAuth2TokenValidatorResult result = this.validator.validate(logoutToken().build());
		assertThat(result.getErrors()).isEmpty();
	}

	// gh-20271
	@ParameterizedTest
	@CsvSource({ "events, events claim must not be null", "iss, iss claim must not be null",
			"aud, aud claim must not be null", "iat, iat claim must not be null", "jti, jti claim must not be null" })
	void validateWhenRequiredClaimMissingThenInvalidLogoutToken(String claim, String description) {
		OAuth2TokenValidatorResult result = this.validator
			.validate(logoutToken().claims((claims) -> claims.remove(claim)).build());
		assertThat(result.getErrors()).extracting(OAuth2Error::getErrorCode, OAuth2Error::getDescription)
			.containsExactly(tuple(OAuth2ErrorCodes.INVALID_TOKEN, description));
	}

	// gh-20271
	@Test
	void validateWhenEveryRequiredClaimMissingThenAllErrorsCollected() {
		Jwt jwt = Jwt.withTokenValue("token")
			.header("alg", "RS256")
			.claim(LogoutTokenClaimNames.SUB, "subject")
			.build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription)
			.containsExactlyInAnyOrder("events claim must not be null", "iss claim must not be null",
					"aud claim must not be null", "iat claim must not be null", "jti claim must not be null");
	}

	// gh-20271
	@Test
	void validateWhenJtiEmptyThenInvalidLogoutToken() {
		OAuth2TokenValidatorResult result = this.validator
			.validate(logoutToken().claim(LogoutTokenClaimNames.JTI, "").build());
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription)
			.containsExactly("jti claim must not be empty");
	}

	@ParameterizedTest
	@ValueSource(strings = { "https://wrong.example.com", "urn:example:issuer" })
	void validateWhenIssuerDoesNotMatchRegistrationThenInvalidLogoutToken(String issuer) {
		OAuth2TokenValidatorResult result = this.validator
			.validate(logoutToken().claim(LogoutTokenClaimNames.ISS, issuer).build());
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription)
			.containsExactly("iss claim value must match `ClientRegistration#getProviderDetails#getIssuerUri`");
	}

	@Test
	void validateWhenAudienceExcludesClientIdThenInvalidLogoutToken() {
		OAuth2TokenValidatorResult result = this.validator
			.validate(logoutToken().claim(LogoutTokenClaimNames.AUD, List.of("other-client-id")).build());
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription)
			.containsExactly("aud claim value must include `ClientRegistration#getClientId`");
	}

	@Test
	void validateWhenSubjectAndSessionIdMissingThenInvalidLogoutToken() {
		OAuth2TokenValidatorResult result = this.validator
			.validate(logoutToken().claims((claims) -> claims.remove(LogoutTokenClaimNames.SUB)).build());
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription)
			.containsExactly("sub and sid claims must not both be null");
	}

	private Jwt.Builder logoutToken() {
		return Jwt.withTokenValue("token")
			.header("alg", "RS256")
			.claim(LogoutTokenClaimNames.ISS, this.registration.getProviderDetails().getIssuerUri())
			.claim(LogoutTokenClaimNames.AUD, List.of(this.registration.getClientId()))
			.claim(LogoutTokenClaimNames.IAT, Instant.now())
			.claim(LogoutTokenClaimNames.JTI, "logout-token-id")
			.claim(LogoutTokenClaimNames.SUB, "subject")
			.claim(LogoutTokenClaimNames.EVENTS, Map.of(BACK_CHANNEL_LOGOUT_EVENT, Map.of()));
	}

}
