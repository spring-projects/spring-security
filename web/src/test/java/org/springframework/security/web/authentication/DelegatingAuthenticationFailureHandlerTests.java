/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication;

import java.util.LinkedHashMap;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.security.authentication.AccountExpiredException;
import org.springframework.security.authentication.AccountStatusException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.CredentialsExpiredException;
import org.springframework.security.core.AuthenticationException;

import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;

/**
 * Test class for
 * {@link org.springframework.security.web.authentication.DelegatingAuthenticationFailureHandler}
 *
 * @author Kazuki shimizu
 * @since 4.0
 */
@ExtendWith(MockitoExtension.class)
public class DelegatingAuthenticationFailureHandlerTests {

	@Mock
	private AuthenticationFailureHandler handler1;

	@Mock
	private AuthenticationFailureHandler handler2;

	@Mock
	private AuthenticationFailureHandler defaultHandler;

	@Mock
	private HttpServletRequest request;

	@Mock
	private HttpServletResponse response;

	private LinkedHashMap<Class<? extends AuthenticationException>, AuthenticationFailureHandler> handlers;

	private DelegatingAuthenticationFailureHandler handler;

	@BeforeEach
	public void setup() {
		this.handlers = new LinkedHashMap<>();
	}

	@Test
	public void handleByDefaultHandler() throws Exception {
		this.handlers.put(BadCredentialsException.class, this.handler1);
		this.handler = new DelegatingAuthenticationFailureHandler(this.handlers, this.defaultHandler);
		AuthenticationException exception = new AccountExpiredException("");
		this.handler.onAuthenticationFailure(this.request, this.response, exception);
		verifyNoMoreInteractions(this.handler1, this.handler2);
		verify(this.defaultHandler).onAuthenticationFailure(this.request, this.response, exception);
	}

	@Test
	public void handleByMappedHandlerWithSameType() throws Exception {
		this.handlers.put(BadCredentialsException.class, this.handler1); // same type
		this.handlers.put(AccountStatusException.class, this.handler2);
		this.handler = new DelegatingAuthenticationFailureHandler(this.handlers, this.defaultHandler);
		AuthenticationException exception = new BadCredentialsException("");
		this.handler.onAuthenticationFailure(this.request, this.response, exception);
		verifyNoMoreInteractions(this.handler2, this.defaultHandler);
		verify(this.handler1).onAuthenticationFailure(this.request, this.response, exception);
	}

	@Test
	public void handleByMappedHandlerWithSuperType() throws Exception {
		this.handlers.put(BadCredentialsException.class, this.handler1);
		this.handlers.put(AccountStatusException.class, this.handler2); // super type of
		// CredentialsExpiredException
		this.handler = new DelegatingAuthenticationFailureHandler(this.handlers, this.defaultHandler);
		AuthenticationException exception = new CredentialsExpiredException("");
		this.handler.onAuthenticationFailure(this.request, this.response, exception);
		verifyNoMoreInteractions(this.handler1, this.defaultHandler);
		verify(this.handler2).onAuthenticationFailure(this.request, this.response, exception);
	}

	@Test
	public void handlersIsNull() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new DelegatingAuthenticationFailureHandler(null, this.defaultHandler))
			.withMessage("handlers cannot be null or empty");
	}

	@Test
	public void handlersIsEmpty() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new DelegatingAuthenticationFailureHandler(this.handlers, this.defaultHandler))
			.withMessage("handlers cannot be null or empty");
	}

	@Test
	public void defaultHandlerIsNull() {
		this.handlers.put(BadCredentialsException.class, this.handler1);
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new DelegatingAuthenticationFailureHandler(this.handlers, null))
			.withMessage("defaultHandler cannot be null");
	}

}
