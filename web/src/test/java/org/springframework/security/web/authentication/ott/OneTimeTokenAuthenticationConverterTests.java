/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.ott;

import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.ott.OneTimeTokenAuthenticationToken;
import org.springframework.security.core.Authentication;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link OneTimeTokenAuthenticationConverter}
 *
 * @author Marcus da Coregio
 */
class OneTimeTokenAuthenticationConverterTests {

	private final OneTimeTokenAuthenticationConverter converter = new OneTimeTokenAuthenticationConverter();

	@Test
	void convertWhenTokenParameterThenReturnOneTimeTokenAuthenticationToken() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setParameter("token", "1234");
		OneTimeTokenAuthenticationToken authentication = (OneTimeTokenAuthenticationToken) this.converter
			.convert(request);
		assertThat(authentication).isNotNull();
		assertThat(authentication.getTokenValue()).isEqualTo("1234");
		assertThat(authentication.getPrincipal()).isNull();
	}

	@Test
	void convertWhenTokenAndUsernameParameterThenReturnOneTimeTokenAuthenticationTokenWithUsername() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setParameter("token", "1234");
		OneTimeTokenAuthenticationToken authentication = (OneTimeTokenAuthenticationToken) this.converter
			.convert(request);
		assertThat(authentication).isNotNull();
		assertThat(authentication.getTokenValue()).isEqualTo("1234");
	}

	@Test
	void convertWhenOnlyUsernameParameterThenReturnNull() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setParameter("username", "josh");
		OneTimeTokenAuthenticationToken authentication = (OneTimeTokenAuthenticationToken) this.converter
			.convert(request);
		assertThat(authentication).isNull();
	}

	@Test
	void convertWhenNoTokenParameterThenNull() {
		Authentication authentication = this.converter.convert(new MockHttpServletRequest());
		assertThat(authentication).isNull();
	}

}
