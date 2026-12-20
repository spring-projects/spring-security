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

import org.springframework.security.oauth2.client.oidc.authentication.logout.LogoutTokenClaimNames;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.TestClientRegistrations;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link OidcBackChannelLogoutTokenValidator}.
 */
public class OidcBackChannelLogoutTokenValidatorTests {

	private static final String BACK_CHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";

	private final ClientRegistration registration = TestClientRegistrations.clientRegistration()
		.issuerUri("https://idp.example.com")
		.clientId("client-id")
		.build();

	private final OidcBackChannelLogoutTokenValidator validator = new OidcBackChannelLogoutTokenValidator(
			this.registration);

	@Test
	void validateWhenValidLogoutTokenThenSucceeds() {
		Jwt jwt = validLogoutTokenBuilder().build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isFalse();
	}

	// gh-20271
	@Test
	void validateWhenMissingEventsClaimThenReturnsFailure() {
		Jwt jwt = validLogoutTokenBuilder().claims((claims) -> claims.remove(LogoutTokenClaimNames.EVENTS)).build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription)
			.contains("events claim must not be null");
	}

	// gh-20271
	@Test
	void validateWhenEventsClaimIsNotMapThenReturnsFailure() {
		Jwt jwt = validLogoutTokenBuilder().claim(LogoutTokenClaimNames.EVENTS, "invalid").build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription).contains("events claim must be a map");
	}

	// gh-20271
	@Test
	void validateWhenEventsClaimMissingBackChannelKeyThenReturnsFailure() {
		Jwt jwt = validLogoutTokenBuilder().claim(LogoutTokenClaimNames.EVENTS, Map.of()).build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription)
			.contains("events claim map must contain \"" + BACK_CHANNEL_LOGOUT_EVENT + "\" key");
	}

	// gh-20271
	@Test
	void validateWhenEventsBackChannelValueIsNonEmptyMapThenReturnsFailure() {
		Jwt jwt = validLogoutTokenBuilder()
			.claim(LogoutTokenClaimNames.EVENTS, Map.of(BACK_CHANNEL_LOGOUT_EVENT, Map.of("extra", "value")))
			.build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription)
			.contains("events claim \"" + BACK_CHANNEL_LOGOUT_EVENT + "\" value must be an empty map");
	}

	// gh-20271
	@Test
	void validateWhenEventsBackChannelValueIsNotMapThenReturnsFailure() {
		Jwt jwt = validLogoutTokenBuilder()
			.claim(LogoutTokenClaimNames.EVENTS, Map.of(BACK_CHANNEL_LOGOUT_EVENT, "invalid"))
			.build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription)
			.contains("events claim \"" + BACK_CHANNEL_LOGOUT_EVENT + "\" value must be an empty map");
	}

	// gh-20271
	@Test
	void validateWhenMissingIssuerClaimThenReturnsFailure() {
		Jwt jwt = validLogoutTokenBuilder().claims((claims) -> claims.remove(LogoutTokenClaimNames.ISS)).build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription).contains("iss claim must not be null");
	}

	// gh-20271
	@Test
	void validateWhenIssuerClaimIsNotUrlThenReturnsFailure() {
		Jwt jwt = validLogoutTokenBuilder().claim(LogoutTokenClaimNames.ISS, "not-a-url").build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription)
			.contains("iss claim value must match `ClientRegistration#getProviderDetails#getIssuerUri`");
	}

	// gh-20271
	@Test
	void validateWhenMissingAudienceClaimThenReturnsFailure() {
		Jwt jwt = validLogoutTokenBuilder().claims((claims) -> claims.remove(LogoutTokenClaimNames.AUD)).build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription).contains("aud claim must not be null");
	}

	// gh-20271
	@Test
	void validateWhenAudienceClaimIsEmptyThenReturnsFailure() {
		Jwt jwt = validLogoutTokenBuilder().claim(LogoutTokenClaimNames.AUD, List.of()).build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription)
			.contains("aud claim value must include `ClientRegistration#getClientId`");
	}

	// gh-20271
	@Test
	void validateWhenMissingIssuedAtClaimThenReturnsFailure() {
		Jwt jwt = validLogoutTokenBuilder().claims((claims) -> claims.remove(LogoutTokenClaimNames.IAT)).build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription).contains("iat claim must not be null");
	}

	// gh-20271
	@Test
	void validateWhenMissingJtiClaimThenReturnsFailure() {
		Jwt jwt = validLogoutTokenBuilder().claims((claims) -> claims.remove(LogoutTokenClaimNames.JTI)).build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription).contains("jti claim must not be null");
	}

	// gh-20271
	@Test
	void validateWhenEmptyOrBlankJtiClaimThenReturnsFailure() {
		Jwt emptyJti = validLogoutTokenBuilder().claim(LogoutTokenClaimNames.JTI, "").build();
		OAuth2TokenValidatorResult emptyResult = this.validator.validate(emptyJti);
		assertThat(emptyResult.hasErrors()).isTrue();
		assertThat(emptyResult.getErrors()).extracting(OAuth2Error::getDescription)
			.contains("jti claim must not be empty");

		Jwt blankJti = validLogoutTokenBuilder().claim(LogoutTokenClaimNames.JTI, "   ").build();
		OAuth2TokenValidatorResult blankResult = this.validator.validate(blankJti);
		assertThat(blankResult.hasErrors()).isTrue();
		assertThat(blankResult.getErrors()).extracting(OAuth2Error::getDescription)
			.contains("jti claim must not be empty");
	}

	@Test
	void validateWhenMissingSubjectAndSessionIdThenReturnsFailure() {
		Jwt jwt = validLogoutTokenBuilder().claims((claims) -> claims.remove(LogoutTokenClaimNames.SUB)).build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription)
			.contains("sub and sid claims must not both be null");
	}

	@Test
	void validateWhenNonceClaimPresentThenReturnsFailure() {
		Jwt jwt = validLogoutTokenBuilder().claim("nonce", "12345").build();
		OAuth2TokenValidatorResult result = this.validator.validate(jwt);
		assertThat(result.hasErrors()).isTrue();
		assertThat(result.getErrors()).extracting(OAuth2Error::getDescription)
			.contains("nonce claim must not be present");
	}

	private Jwt.Builder validLogoutTokenBuilder() {
		return Jwt.withTokenValue("token")
			.header("alg", "RS256")
			.claim(LogoutTokenClaimNames.EVENTS, Map.of(BACK_CHANNEL_LOGOUT_EVENT, Map.of()))
			.issuer("https://idp.example.com")
			.audience(List.of("client-id"))
			.issuedAt(Instant.now())
			.jti("jti-123")
			.subject("user");
	}

}
