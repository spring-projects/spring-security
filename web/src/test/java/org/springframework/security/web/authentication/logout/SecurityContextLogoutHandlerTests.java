/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.logout;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.test.util.ReflectionTestUtils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * @author Rob Winch
 */
public class SecurityContextLogoutHandlerTests {

	private MockHttpServletRequest request;

	private MockHttpServletResponse response;

	private SecurityContextLogoutHandler handler;

	@BeforeEach
	public void setUp() {
		this.request = new MockHttpServletRequest();
		this.response = new MockHttpServletResponse();
		this.handler = new SecurityContextLogoutHandler();
		SecurityContext context = SecurityContextHolder.createEmptyContext();
		context.setAuthentication(
				new TestingAuthenticationToken("user", "password", AuthorityUtils.createAuthorityList("ROLE_USER")));
		SecurityContextHolder.setContext(context);
	}

	@AfterEach
	public void tearDown() {
		SecurityContextHolder.clearContext();
	}

	// SEC-2025
	@Test
	public void clearsAuthentication() {
		SecurityContext beforeContext = SecurityContextHolder.getContext();
		this.handler.logout(this.request, this.response, SecurityContextHolder.getContext().getAuthentication());
		assertThat(beforeContext.getAuthentication()).isNull();
	}

	@Test
	public void disableClearsAuthentication() {
		this.handler.setClearAuthentication(false);
		SecurityContext beforeContext = SecurityContextHolder.getContext();
		Authentication beforeAuthentication = beforeContext.getAuthentication();
		this.handler.logout(this.request, this.response, SecurityContextHolder.getContext().getAuthentication());
		assertThat(beforeContext.getAuthentication()).isNotNull();
		assertThat(beforeContext.getAuthentication()).isSameAs(beforeAuthentication);
	}

	@Test
	public void logoutWhenSecurityContextRepositoryThenSaveEmptyContext() {
		SecurityContextRepository repository = mock(SecurityContextRepository.class);
		this.handler.setSecurityContextRepository(repository);
		this.handler.logout(this.request, this.response, SecurityContextHolder.getContext().getAuthentication());
		verify(repository).saveContext(eq(SecurityContextHolder.createEmptyContext()), any(), any());
	}

	@Test
	public void logoutWhenClearAuthenticationFalseThenSaveEmptyContext() {
		SecurityContextRepository repository = mock(SecurityContextRepository.class);
		this.handler.setSecurityContextRepository(repository);
		this.handler.setClearAuthentication(false);
		this.handler.logout(this.request, this.response, SecurityContextHolder.getContext().getAuthentication());
		verify(repository).saveContext(eq(SecurityContextHolder.createEmptyContext()), any(), any());
	}

	@Test
	public void constructorWhenDefaultSecurityContextRepositoryThenHttpSessionSecurityContextRepository() {
		SecurityContextRepository securityContextRepository = (SecurityContextRepository) ReflectionTestUtils
			.getField(this.handler, "securityContextRepository");
		assertThat(securityContextRepository).isInstanceOf(HttpSessionSecurityContextRepository.class);
	}

	@Test
	public void setSecurityContextRepositoryWhenNullThenException() {
		assertThatExceptionOfType(IllegalArgumentException.class)
			.isThrownBy(() -> this.handler.setSecurityContextRepository(null))
			.withMessage("securityContextRepository cannot be null");
	}

}
