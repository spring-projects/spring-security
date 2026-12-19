/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.test.web.servlet;

import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.test.web.servlet.ResultMatcher;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Ensures that the MockMvcResult redirects to the saved RequestCache.getRedirectUrl().
 */
public final class RequestCacheResultMatcher {

	/**
	 * Verifies that the MockMvcResult redirects to the saved
	 * RequestCache.getRedirectUrl().
	 * @return a ResultMatcher that performs the verification.
	 */
	public static ResultMatcher redirectToCachedRequest() {
		return (mvcResult) -> {
			RequestCache requestCache = new HttpSessionRequestCache();
			MockHttpServletResponse response = mvcResult.getResponse();
			SavedRequest savedRequest = requestCache.getRequest(mvcResult.getRequest(), response);
			assertThat(savedRequest).describedAs("savedRequest cannot be null").isNotNull();
			String cachedRedirectUrl = savedRequest.getRedirectUrl();
			assertThat(response.getRedirectedUrl()).isEqualTo(cachedRedirectUrl);
		};
	}

	private RequestCacheResultMatcher() {
	}

}
