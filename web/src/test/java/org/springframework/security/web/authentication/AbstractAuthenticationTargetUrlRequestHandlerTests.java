/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @author Dayan Kodippily
 */
public class AbstractAuthenticationTargetUrlRequestHandlerTests {

	public static final String REQUEST_URI = "https://example.org";

	public static final String DEFAULT_TARGET_URL = "/defaultTarget";

	public static final String REFERER_URL = "https://www.springsource.com/";

	public static final String TARGET_URL = "https://example.org/target";

	private MockHttpServletRequest request;

	private MockHttpServletResponse response;

	private AbstractAuthenticationTargetUrlRequestHandler handler;

	@BeforeEach
	void setUp() {
		this.request = new MockHttpServletRequest();
		this.response = new MockHttpServletResponse();
		this.handler = new AbstractAuthenticationTargetUrlRequestHandler() {
			@Override
			protected String determineTargetUrl(HttpServletRequest request, HttpServletResponse response) {
				return super.determineTargetUrl(request, response);
			}
		};
		this.handler.setDefaultTargetUrl(DEFAULT_TARGET_URL);
		this.request.setRequestURI(REQUEST_URI);
	}

	@Test
	void returnDefaultTargetUrlIfUseDefaultTargetUrlTrue() {
		this.handler.setAlwaysUseDefaultTargetUrl(true);
		assertThat(this.handler.determineTargetUrl(this.request, this.response)).isEqualTo(DEFAULT_TARGET_URL);
	}

	@Test
	void returnTargetUrlParamValueIfParamHasValue() {
		this.handler.setTargetUrlParameter("param");
		this.request.setParameter("param", TARGET_URL);
		assertThat(this.handler.determineTargetUrl(this.request, this.response)).isEqualTo(TARGET_URL);
	}

	@Test
	void targetUrlParamValueTakePrecedenceOverRefererIfParamHasValue() {
		this.handler.setUseReferer(true);
		this.handler.setTargetUrlParameter("param");
		this.request.setParameter("param", TARGET_URL);
		assertThat(this.handler.determineTargetUrl(this.request, this.response)).isEqualTo(TARGET_URL);
	}

	@Test
	void returnDefaultTargetUrlIfTargetUrlParamHasNoValue() {
		this.handler.setTargetUrlParameter("param");
		this.request.setParameter("param", "");
		assertThat(this.handler.determineTargetUrl(this.request, this.response)).isEqualTo(DEFAULT_TARGET_URL);
	}

	@Test
	void returnDefaultTargetUrlIfTargetUrlParamHasNoValueContainsOnlyWhiteSpaces() {
		this.handler.setTargetUrlParameter("param");
		this.request.setParameter("param", "   ");
		assertThat(this.handler.determineTargetUrl(this.request, this.response)).isEqualTo(DEFAULT_TARGET_URL);
	}

	@Test
	void returnRefererUrlIfUseRefererIsTrue() {
		this.handler.setUseReferer(true);
		this.request.addHeader("Referer", REFERER_URL);
		assertThat(this.handler.determineTargetUrl(this.request, this.response)).isEqualTo(REFERER_URL);
	}

	@Test
	void returnDefaultTargetUrlIfUseRefererIsFalse() {
		this.handler.setUseReferer(false);
		this.request.addHeader("Referer", REFERER_URL);
		assertThat(this.handler.determineTargetUrl(this.request, this.response)).isEqualTo(DEFAULT_TARGET_URL);
	}

	@Test
	void setRedirectStrategyWhenGivenNullThenThrowsException() {
		assertThatIllegalArgumentException().isThrownBy(() -> this.handler.setRedirectStrategy(null));
	}

	// gh-18805
	@Test
	void returnDefaultUrlIfUseRefererIsTrueAndRefererHeaderIsEmpty() {
		this.handler.setUseReferer(true);
		this.request.addHeader("Referer", "");
		assertThat(this.handler.determineTargetUrl(this.request, this.response)).isEqualTo(DEFAULT_TARGET_URL);
	}

}
