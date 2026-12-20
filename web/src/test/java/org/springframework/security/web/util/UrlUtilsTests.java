/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.util;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Test for {@link UrlUtils}
 *
 * @author Luke Taylor
 */
public class UrlUtilsTests {

	@ParameterizedTest
	@CsvSource(textBlock = """
			 , https://example.com,
			'', https://example.com,
			/, https://example.com/,
			requestUri, https://example.com/requestUri,
			/requestUri, https://example.com/requestUri,
			requestUri/, https://example.com/requestUri/,
			/requestUri/, https://example.com/requestUri/,
			//requestUri//, https://example.com//requestUri//
			""")
	public void buildFullRequestUrl(String requestUri, String expected) {

		MockHttpServletRequest request = new MockHttpServletRequest("GET", requestUri);
		request.setScheme("https");
		request.setServerName("example.com");
		request.setServerPort(443);
		assertThat(UrlUtils.buildFullRequestUrl(request)).isEqualTo(expected);
	}

	@Test
	public void absoluteUrlsAreMatchedAsAbsolute() {
		assertThat(UrlUtils.isAbsoluteUrl("https://something/")).isTrue();
		assertThat(UrlUtils.isAbsoluteUrl("http1://something/")).isTrue();
		assertThat(UrlUtils.isAbsoluteUrl("HTTP://something/")).isTrue();
		assertThat(UrlUtils.isAbsoluteUrl("https://something/")).isTrue();
		assertThat(UrlUtils.isAbsoluteUrl("a://something/")).isTrue();
		assertThat(UrlUtils.isAbsoluteUrl("zz+zz.zz-zz://something/")).isTrue();
	}

	@Test
	public void isAbsoluteUrlWhenNullThenFalse() {
		assertThat(UrlUtils.isAbsoluteUrl(null)).isFalse();
	}

	@Test
	public void isAbsoluteUrlWhenEmptyThenFalse() {
		assertThat(UrlUtils.isAbsoluteUrl("")).isFalse();
	}

	@Test
	public void isValidRedirectUrlWhenNullThenFalse() {
		assertThat(UrlUtils.isValidRedirectUrl(null)).isFalse();
	}

	@Test
	public void isValidRedirectUrlWhenEmptyThenFalse() {
		assertThat(UrlUtils.isValidRedirectUrl("")).isFalse();
	}

}
