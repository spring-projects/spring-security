/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.http;

import java.io.IOException;

import org.junit.jupiter.api.Test;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.mock.http.client.MockClientHttpResponse;
import org.springframework.security.oauth2.core.OAuth2AuthorizationException;
import org.springframework.security.oauth2.core.OAuth2Error;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Tests for {@link OAuth2ErrorHandler}.
 *
 * @author Ngoc Nhan
 */
public class OAuth2ErrorHandlerTests {

	private OAuth2ErrorHandler errorHandler = new OAuth2ErrorHandler();

	private HttpRequest request = mock();

	@Test
	public void handleErrorWhenErrorResponseBodyThenHandled() {

		String errorResponse = """
				{
					"error": "unauthorized_client",
					"error_description": "The client is not authorized"
				}
				""";

		MockClientHttpResponse response = new MockClientHttpResponse(errorResponse.getBytes(), HttpStatus.BAD_REQUEST);

		assertThatExceptionOfType(OAuth2AuthorizationException.class)
			.isThrownBy(() -> this.errorHandler.handle(this.request, response))
			.withMessage("[unauthorized_client] The client is not authorized");
	}

	@Test
	public void handleErrorWhenOAuth2ErrorConverterSetThenCalled() throws IOException {

		HttpMessageConverter<OAuth2Error> oauth2ErrorConverter = mock();
		this.errorHandler.setErrorConverter(oauth2ErrorConverter);
		String errorResponse = """
				{
					"errorCode": "unauthorized_client",
					"errorSummary": "The client is not authorized"
				}
				""";
		MockClientHttpResponse response = new MockClientHttpResponse(errorResponse.getBytes(), HttpStatus.BAD_REQUEST);

		given(oauth2ErrorConverter.read(any(), any()))
			.willReturn(new OAuth2Error("unauthorized_client", "The client is not authorized", null));

		assertThatExceptionOfType(OAuth2AuthorizationException.class)
			.isThrownBy(() -> this.errorHandler.handle(this.request, response))
			.withMessage("[unauthorized_client] The client is not authorized");
		verify(oauth2ErrorConverter).read(eq(OAuth2Error.class), eq(response));
	}

	@Test
	public void handleErrorWhenErrorResponseWwwAuthenticateHeaderThenHandled() {

		String wwwAuthenticateHeader = "Bearer realm=\"auth-realm\" error=\"insufficient_scope\" error_description=\"The access token expired\"";
		MockClientHttpResponse response = new MockClientHttpResponse(new byte[0], HttpStatus.BAD_REQUEST);
		response.getHeaders().add(HttpHeaders.WWW_AUTHENTICATE, wwwAuthenticateHeader);

		assertThatExceptionOfType(OAuth2AuthorizationException.class)
			.isThrownBy(() -> this.errorHandler.handle(this.request, response))
			.withMessage("[insufficient_scope] The access token expired");
	}

	@Test
	public void handleErrorWhenErrorResponseWithInvalidWwwAuthenticateHeaderThenHandled() {

		String invalidWwwAuthenticateHeader = "Unauthorized";
		MockClientHttpResponse response = new MockClientHttpResponse(new byte[0], HttpStatus.BAD_REQUEST);
		response.getHeaders().add(HttpHeaders.WWW_AUTHENTICATE, invalidWwwAuthenticateHeader);

		assertThatExceptionOfType(OAuth2AuthorizationException.class)
			.isThrownBy(() -> this.errorHandler.handle(this.request, response))
			.withMessage("[server_error] ");
	}

}
