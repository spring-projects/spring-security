/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.util.matcher;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link ParameterRequestMatcher}
 *
 * @author Josh Cummings
 */
@ExtendWith(MockitoExtension.class)
public class ParameterRequestMatcherTests {

	@Test
	public void matchesWhenNameThenMatchesOnParameterName() {
		ParameterRequestMatcher matcher = new ParameterRequestMatcher("name");
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/foo/bar");
		assertThat(matcher.matches(request)).isFalse();
		request.setParameter("name", "value");
		assertThat(matcher.matches(request)).isTrue();
	}

	@Test
	public void matchesWhenNameAndValueThenMatchesOnBoth() {
		ParameterRequestMatcher matcher = new ParameterRequestMatcher("name", "value");
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/foo/bar");
		request.setParameter("name", "value");
		assertThat(matcher.matches(request)).isTrue();
		request.setParameter("name", "wrong");
		assertThat(matcher.matches(request)).isFalse();
	}

	@Test
	public void matchesWhenValuePlaceholderThenMatchesOnName() {
		ParameterRequestMatcher matcher = new ParameterRequestMatcher("name", "{placeholder}");
		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/foo/bar");
		request.setParameter("name", "value");
		RequestMatcher.MatchResult result = matcher.matcher(request);
		assertThat(result.isMatch()).isTrue();
		assertThat(result.getVariables().get("placeholder")).isEqualTo("value");
	}

}
