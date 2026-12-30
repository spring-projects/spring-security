/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.authentication;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link OAuth2PushedAuthorizationRequestUri}.
 *
 * @author Josh Cummings
 * @author Andrey Litvitski
 */
public class OAuth2PushedAuthorizationRequestUriTests {

	@Test
	public void parseWhenValidRequestUriThenReturnsExpectedValues() {
		String state = "abcXYZ123-abcXYZ123";
		long epochMilli = 1700000000000L;
		String requestUri = "urn:ietf:params:oauth:request_uri:" + state + "___" + epochMilli;

		OAuth2PushedAuthorizationRequestUri parsed = OAuth2PushedAuthorizationRequestUri.parse(requestUri);

		assertThat(parsed.getRequestUri()).isEqualTo(requestUri);
		assertThat(parsed.getState()).isEqualTo(state + "___" + epochMilli);
		assertThat(parsed.getExpiresAt()).isEqualTo(Instant.ofEpochMilli(epochMilli));
	}

	@Test
	public void createWhenParsedThenReturnsEquivalentValues() {
		Instant expiresAt = Instant.ofEpochMilli(1700000000000L);

		OAuth2PushedAuthorizationRequestUri created = OAuth2PushedAuthorizationRequestUri.create(expiresAt);
		OAuth2PushedAuthorizationRequestUri parsed = OAuth2PushedAuthorizationRequestUri.parse(created.getRequestUri());

		assertThat(parsed.getRequestUri()).isEqualTo(created.getRequestUri());
		assertThat(parsed.getState()).isEqualTo(created.getState());
		assertThat(parsed.getExpiresAt()).isEqualTo(created.getExpiresAt());
	}

	@Test
	public void parseWhenStateContainsDelimiterThenParsesSuccessfully() {
		String state = "xXMGJTZwzXIFL8i_DFu_EM8IeWC___frCWjpiF2q-xs=";
		long epochMillis = 1781670640281L;
		String requestUri = "urn:ietf:params:oauth:request_uri:" + state + "___" + epochMillis;

		OAuth2PushedAuthorizationRequestUri parsedUri = OAuth2PushedAuthorizationRequestUri.parse(requestUri);

		assertThat(parsedUri.getRequestUri()).isEqualTo(requestUri);
		assertThat(parsedUri.getState()).isEqualTo(state + "___" + epochMillis);
		assertThat(parsedUri.getExpiresAt()).isEqualTo(Instant.ofEpochMilli(epochMillis));
	}

}
