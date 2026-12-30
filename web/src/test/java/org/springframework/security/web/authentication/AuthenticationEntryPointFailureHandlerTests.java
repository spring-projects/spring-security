/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication;

import org.junit.jupiter.api.Test;

import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.web.AuthenticationEntryPoint;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.Mockito.mock;

/**
 * Tests for {@link AuthenticationEntryPointFailureHandler}
 */
public class AuthenticationEntryPointFailureHandlerTests {

	@Test
	void onAuthenticationFailureWhenRethrowingThenAuthenticationServiceExceptionSwallowed() throws Exception {
		AuthenticationEntryPoint entryPoint = mock(AuthenticationEntryPoint.class);
		AuthenticationEntryPointFailureHandler handler = new AuthenticationEntryPointFailureHandler(entryPoint);
		handler.setRethrowAuthenticationServiceException(false);
		handler.onAuthenticationFailure(null, null, new AuthenticationServiceException("fail"));
	}

	@Test
	void handleWhenDefaultsThenAuthenticationServiceExceptionRethrown() {
		AuthenticationEntryPoint entryPoint = mock(AuthenticationEntryPoint.class);
		AuthenticationEntryPointFailureHandler handler = new AuthenticationEntryPointFailureHandler(entryPoint);
		assertThatExceptionOfType(AuthenticationServiceException.class)
			.isThrownBy(() -> handler.onAuthenticationFailure(null, null, new AuthenticationServiceException("fail")));
	}

}
