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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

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
 *
 * <p>
 * A logout token that is missing a required claim must be reported as a validation
 * failure. Throwing instead of reporting makes the endpoint answer 500, because the
 * exception is not a {@code BadJwtException} and so is not translated into an OAuth 2.0
 * error response.
 *
 * @author Soham Kulkarni
 */
public class OidcBackChannelLogoutTokenValidatorTests {

	private static final String BACK_CHANNEL_LOGOUT_EVENT = "http://schemas.openid.net/event/backchannel-logout";

	private final ClientRegistration clientRegistration = TestClientRegistrations.clientRegistration().build();

	private final OidcBackChannelLogoutTokenValidator validator = new OidcBackChannelLogoutTokenValidator(
			this.clientRegistration);

	@Test
	public void validateWhenAllClaimsPresentThenNoErrors() {
		OAuth2TokenValidatorResult result = validate((claims) -> {
		});

		assertThat(result.hasErrors()).isFalse();
	}

	@Test
	public void validateWhenEventsClaimMissingThenReportsError() {
		OAuth2TokenValidatorResult result = validate((claims) -> claims.remove(LogoutTokenClaimNames.EVENTS));

		assertThat(descriptions(result)).contains("events claim must not be null");
	}

	@Test
	public void validateWhenIssuerClaimMissingThenReportsError() {
		OAuth2TokenValidatorResult result = validate((claims) -> claims.remove(LogoutTokenClaimNames.ISS));

		assertThat(descriptions(result)).contains("iss claim must not be null");
	}

	@Test
	public void validateWhenAudienceClaimMissingThenReportsError() {
		OAuth2TokenValidatorResult result = validate((claims) -> claims.remove(LogoutTokenClaimNames.AUD));

		assertThat(descriptions(result)).contains("aud claim must not be null");
	}

	@Test
	public void validateWhenJwtIdClaimMissingThenReportsError() {
		OAuth2TokenValidatorResult result = validate((claims) -> claims.remove(LogoutTokenClaimNames.JTI));

		assertThat(descriptions(result)).contains("jti claim must not be null");
	}

	private OAuth2TokenValidatorResult validate(Consumer<Map<String, Object>> claimsCustomizer) {
		Map<String, Object> claims = new HashMap<>();
		claims.put(LogoutTokenClaimNames.ISS, "https://example.com");
		claims.put(LogoutTokenClaimNames.AUD, List.of("client-id"));
		claims.put(LogoutTokenClaimNames.IAT, Instant.now());
		claims.put(LogoutTokenClaimNames.JTI, "logout-token-id");
		claims.put(LogoutTokenClaimNames.SUB, "subject");
		claims.put(LogoutTokenClaimNames.EVENTS, Map.of(BACK_CHANNEL_LOGOUT_EVENT, Map.of()));
		claimsCustomizer.accept(claims);
		Jwt jwt = Jwt.withTokenValue("logout-token").header("alg", "none").claims((claim) -> claim.putAll(claims)).build();
		return this.validator.validate(jwt);
	}

	private static List<String> descriptions(OAuth2TokenValidatorResult result) {
		return result.getErrors().stream().map(OAuth2Error::getDescription).toList();
	}

}
