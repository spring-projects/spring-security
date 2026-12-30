/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.util.matcher;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.Test;

import org.springframework.http.HttpMethod;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Nick McKinney
 */
public class DispatcherTypeRequestMatcherTests {

	@Test
	public void matches_dispatcher_type() {
		HttpServletRequest request = mockHttpServletRequest(DispatcherType.ERROR, HttpMethod.GET);
		DispatcherTypeRequestMatcher matcher = new DispatcherTypeRequestMatcher(DispatcherType.ERROR);

		assertThat(matcher.matches(request)).isTrue();
	}

	@Test
	public void matches_dispatcher_type_and_http_method() {
		HttpServletRequest request = mockHttpServletRequest(DispatcherType.ERROR, HttpMethod.GET);
		DispatcherTypeRequestMatcher matcher = new DispatcherTypeRequestMatcher(DispatcherType.ERROR, HttpMethod.GET);

		assertThat(matcher.matches(request)).isTrue();
	}

	@Test
	public void does_not_match_wrong_type() {
		HttpServletRequest request = mockHttpServletRequest(DispatcherType.FORWARD, HttpMethod.GET);
		DispatcherTypeRequestMatcher matcher = new DispatcherTypeRequestMatcher(DispatcherType.ERROR);

		assertThat(matcher.matches(request)).isFalse();
	}

	@Test
	public void does_not_match_with_wrong_http_method() {
		HttpServletRequest request = mockHttpServletRequest(DispatcherType.ERROR, HttpMethod.GET);
		DispatcherTypeRequestMatcher matcher = new DispatcherTypeRequestMatcher(DispatcherType.ERROR, HttpMethod.POST);

		assertThat(matcher.matches(request)).isFalse();
	}

	@Test
	public void null_http_method_matches_any_http_method() {
		HttpServletRequest request = mockHttpServletRequest(DispatcherType.ERROR, HttpMethod.POST);
		DispatcherTypeRequestMatcher matcher = new DispatcherTypeRequestMatcher(DispatcherType.ERROR, null);

		assertThat(matcher.matches(request)).isTrue();
	}

	private HttpServletRequest mockHttpServletRequest(DispatcherType dispatcherType, HttpMethod httpMethod) {
		MockHttpServletRequest mockHttpServletRequest = new MockHttpServletRequest();
		mockHttpServletRequest.setDispatcherType(dispatcherType);
		mockHttpServletRequest.setMethod(httpMethod.name());
		return mockHttpServletRequest;
	}

}
