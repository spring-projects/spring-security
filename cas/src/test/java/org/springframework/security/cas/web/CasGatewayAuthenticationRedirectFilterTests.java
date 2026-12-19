/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.cas.web;

import java.io.IOException;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import org.junit.jupiter.api.Test;

import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.cas.ServiceProperties;
import org.springframework.security.web.savedrequest.RequestCache;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Tests for {@link CasGatewayAuthenticationRedirectFilter}.
 *
 * @author Jerome LELEU
 * @author Marcus da Coregio
 */
public class CasGatewayAuthenticationRedirectFilterTests {

	private static final String CAS_LOGIN_URL = "http://mycasserver/login";

	CasGatewayAuthenticationRedirectFilter filter = new CasGatewayAuthenticationRedirectFilter(CAS_LOGIN_URL,
			serviceProperties());

	@Test
	void doFilterWhenMatchesThenSavesRequestAndSavesAttributeAndSendRedirect() throws IOException, ServletException {
		RequestCache requestCache = mock();
		MockHttpServletRequest request = new MockHttpServletRequest();
		MockHttpServletResponse response = new MockHttpServletResponse();
		this.filter.setRequestMatcher((req) -> true);
		this.filter.setRequestCache(requestCache);
		this.filter.doFilter(request, response, new MockFilterChain());
		assertThat(response.getStatus()).isEqualTo(HttpStatus.FOUND.value());
		assertThat(response.getHeader("Location"))
			.isEqualTo("http://mycasserver/login?service=http%3A%2F%2Flocalhost%2Flogin%2Fcas&gateway=true");
		verify(requestCache).saveRequest(request, response);
	}

	@Test
	void doFilterWhenNotMatchThenContinueFilter() throws ServletException, IOException {
		this.filter.setRequestMatcher((req) -> false);
		FilterChain chain = mock();
		MockHttpServletResponse response = mock();
		this.filter.doFilter(new MockHttpServletRequest(), response, chain);
		verify(chain).doFilter(any(), any());
		verifyNoInteractions(response);
	}

	@Test
	void doFilterWhenSendRenewTrueThenIgnores() throws ServletException, IOException {
		ServiceProperties serviceProperties = serviceProperties();
		serviceProperties.setSendRenew(true);
		this.filter = new CasGatewayAuthenticationRedirectFilter(CAS_LOGIN_URL, serviceProperties);
		MockHttpServletRequest request = new MockHttpServletRequest();
		MockHttpServletResponse response = new MockHttpServletResponse();
		this.filter.setRequestMatcher((req) -> true);
		this.filter.doFilter(request, response, new MockFilterChain());
		assertThat(response.getStatus()).isEqualTo(HttpStatus.FOUND.value());
		assertThat(response.getHeader("Location"))
			.isEqualTo("http://mycasserver/login?service=http%3A%2F%2Flocalhost%2Flogin%2Fcas&gateway=true");
	}

	private static ServiceProperties serviceProperties() {
		ServiceProperties serviceProperties = new ServiceProperties();
		serviceProperties.setService("http://localhost/login/cas");
		return serviceProperties;
	}

}
