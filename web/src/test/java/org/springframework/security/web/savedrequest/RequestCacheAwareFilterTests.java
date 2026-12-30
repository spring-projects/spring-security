/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.savedrequest;

import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.BDDMockito.given;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

public class RequestCacheAwareFilterTests {

	@Test
	public void doFilterWhenHttpSessionRequestCacheConfiguredThenSavedRequestRemovedAfterMatch() throws Exception {
		MockHttpServletRequest request = new MockHttpServletRequest("POST", "/destination");
		MockHttpServletResponse response = new MockHttpServletResponse();
		RequestCache requestCache = mock(RequestCache.class);
		RequestCacheAwareFilter filter = new RequestCacheAwareFilter(requestCache);
		given(requestCache.getMatchingRequest(request, response)).willReturn(request);
		filter.doFilter(request, response, new MockFilterChain());
		verify(requestCache).getMatchingRequest(request, response);
	}

	@Test
	public void doFilterWhenCookieRequestCacheConfiguredThenExpiredSavedRequestCookieSetAfterMatch() throws Exception {
		CookieRequestCache cache = new CookieRequestCache();
		RequestCacheAwareFilter filter = new RequestCacheAwareFilter(cache);
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setServerName("abc.com");
		request.setRequestURI("/destination");
		request.setScheme("https");
		request.setServerPort(443);
		request.setSecure(true);
		MockHttpServletResponse response = new MockHttpServletResponse();
		cache.saveRequest(request, response);
		Cookie savedRequest = response.getCookie("REDIRECT_URI");
		savedRequest.setMaxAge(-1);
		savedRequest.setSecure(request.isSecure());
		savedRequest.setPath("/");
		savedRequest.setHttpOnly(true);
		request.setCookies(savedRequest);
		response = new MockHttpServletResponse();
		filter.doFilter(request, response, new MockFilterChain());
		Cookie expiredCookie = response.getCookie("REDIRECT_URI");
		assertThat(expiredCookie).isNotNull();
		assertThat(expiredCookie.getValue()).isEmpty();
		assertThat(expiredCookie.getMaxAge()).isZero();
	}

}
