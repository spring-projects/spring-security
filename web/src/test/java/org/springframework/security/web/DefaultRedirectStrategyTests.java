/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web;

import org.junit.jupiter.api.Test;

import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @author Luke Taylor
 * @author Mark Chesney
 * @since 3.0
 */
public class DefaultRedirectStrategyTests {

	@Test
	public void contextRelativeUrlWithContextNameInHostnameIsHandledCorrectly() throws Exception {
		DefaultRedirectStrategy rds = new DefaultRedirectStrategy();
		rds.setContextRelative(true);
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setContextPath("/context");
		MockHttpServletResponse response = new MockHttpServletResponse();
		rds.sendRedirect(request, response, "https://context.blah.com/context/remainder");
		assertThat(response.getRedirectedUrl()).isEqualTo("remainder");
	}

	// SEC-2177
	@Test
	public void contextRelativeUrlWithMultipleSchemesInHostnameIsHandledCorrectly() throws Exception {
		DefaultRedirectStrategy rds = new DefaultRedirectStrategy();
		rds.setContextRelative(true);
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setContextPath("/context");
		MockHttpServletResponse response = new MockHttpServletResponse();
		rds.sendRedirect(request, response, "https://https://context.blah.com/context/remainder");
		assertThat(response.getRedirectedUrl()).isEqualTo("remainder");
	}

	@Test
	public void contextRelativeShouldThrowExceptionIfURLDoesNotContainContextPath() throws Exception {
		DefaultRedirectStrategy rds = new DefaultRedirectStrategy();
		rds.setContextRelative(true);
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setContextPath("/context");
		MockHttpServletResponse response = new MockHttpServletResponse();
		assertThatIllegalArgumentException()
			.isThrownBy(() -> rds.sendRedirect(request, response, "https://redirectme.somewhere.else"));
	}

	@Test
	public void statusCodeIsHandledCorrectly() throws Exception {
		// given
		DefaultRedirectStrategy redirectStrategy = new DefaultRedirectStrategy();
		redirectStrategy.setStatusCode(HttpStatus.TEMPORARY_REDIRECT);
		MockHttpServletRequest request = new MockHttpServletRequest();
		MockHttpServletResponse response = new MockHttpServletResponse();

		// when
		redirectStrategy.sendRedirect(request, response, "/requested");

		// then
		assertThat(response.isCommitted()).isTrue();
		assertThat(response.getRedirectedUrl()).isEqualTo("/requested");
		assertThat(response.getStatus()).isEqualTo(307);
	}

}
