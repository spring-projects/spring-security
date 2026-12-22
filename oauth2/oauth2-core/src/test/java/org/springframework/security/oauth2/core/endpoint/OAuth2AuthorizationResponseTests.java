/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core.endpoint;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link OAuth2AuthorizationResponse}.
 *
 * @author Joe Grandja
 */
public class OAuth2AuthorizationResponseTests {

	private static final String AUTH_CODE = "auth-code";

	private static final String REDIRECT_URI = "https://example.com";

	private static final String STATE = "state";

	private static final String ERROR_CODE = "error-code";

	private static final String ERROR_DESCRIPTION = "error-description";

	private static final String ERROR_URI = "error-uri";

	@Test
	public void buildSuccessResponseWhenAuthCodeIsNullThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() ->
		// @formatter:off
			OAuth2AuthorizationResponse.success(null)
					.redirectUri(REDIRECT_URI)
					.state(STATE)
					.build()
		// @formatter:on
		);
	}

	@Test
	public void buildSuccessResponseWhenRedirectUriIsNullThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() ->
		// @formatter:off
			OAuth2AuthorizationResponse.success(AUTH_CODE)
					.redirectUri(null)
					.state(STATE)
					.build()
		// @formatter:on
		);
	}

	@Test
	public void buildSuccessResponseWhenStateIsNullThenDoesNotThrowAnyException() {
		// @formatter:off
		OAuth2AuthorizationResponse.success(AUTH_CODE)
				.redirectUri(REDIRECT_URI)
				.state(null)
				.build();
		// @formatter:on
	}

	@Test
	public void buildSuccessResponseWhenAllAttributesProvidedThenAllAttributesAreSet() {
		// @formatter:off
		OAuth2AuthorizationResponse authorizationResponse = OAuth2AuthorizationResponse.success(AUTH_CODE)
				.redirectUri(REDIRECT_URI)
				.state(STATE)
				.build();
		assertThat(authorizationResponse.getCode())
				.isEqualTo(AUTH_CODE);
		assertThat(authorizationResponse.getRedirectUri())
				.isEqualTo(REDIRECT_URI);
		assertThat(authorizationResponse.getState())
				.isEqualTo(STATE);
		// @formatter:on
	}

	@Test
	public void buildSuccessResponseWhenErrorCodeIsSetThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() ->
		// @formatter:off
			OAuth2AuthorizationResponse.success(AUTH_CODE)
					.redirectUri(REDIRECT_URI)
					.state(STATE)
					.errorCode(ERROR_CODE)
					.build()
		// @formatter:on
		);
	}

	@Test
	public void buildErrorResponseWhenErrorCodeIsNullThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() ->
		// @formatter:off
			OAuth2AuthorizationResponse.error(null)
					.redirectUri(REDIRECT_URI)
					.state(STATE)
					.build()
		// @formatter:on
		);
	}

	@Test
	public void buildErrorResponseWhenRedirectUriIsNullThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() ->
		// @formatter:off
			OAuth2AuthorizationResponse.error(ERROR_CODE)
					.redirectUri(null)
					.state(STATE)
					.build()
		// @formatter:on
		);
	}

	@Test
	public void buildErrorResponseWhenStateIsNullThenDoesNotThrowAnyException() {
		// @formatter:off
		OAuth2AuthorizationResponse.error(ERROR_CODE)
				.redirectUri(REDIRECT_URI)
				.state(null)
				.build();
		// @formatter:on
	}

	@Test
	public void buildErrorResponseWhenAllAttributesProvidedThenAllAttributesAreSet() {
		// @formatter:off
		OAuth2AuthorizationResponse authorizationResponse = OAuth2AuthorizationResponse.error(ERROR_CODE)
				.errorDescription(ERROR_DESCRIPTION)
				.errorUri(ERROR_URI)
				.redirectUri(REDIRECT_URI)
				.state(STATE)
				.build();
		assertThat(authorizationResponse.getError().getErrorCode())
				.isEqualTo(ERROR_CODE);
		assertThat(authorizationResponse.getError().getDescription())
				.isEqualTo(ERROR_DESCRIPTION);
		assertThat(authorizationResponse.getError().getUri())
				.isEqualTo(ERROR_URI);
		assertThat(authorizationResponse.getRedirectUri())
				.isEqualTo(REDIRECT_URI);
		assertThat(authorizationResponse.getState())
				.isEqualTo(STATE);
		// @formatter:on
	}

	@Test
	public void buildErrorResponseWhenAuthCodeIsSetThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() ->
		// @formatter:off
			OAuth2AuthorizationResponse.error(ERROR_CODE)
					.redirectUri(REDIRECT_URI)
					.state(STATE)
					.code(AUTH_CODE)
					.build()
		// @formatter:on
		);
	}

}
