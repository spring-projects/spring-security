/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.cas.web;

import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.cas.ServiceProperties;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests {@link CasGatewayResolverRequestMatcher}.
 *
 * @author Marcus da Coregio
 */
class CasGatewayResolverRequestMatcherTests {

	CasGatewayResolverRequestMatcher matcher = new CasGatewayResolverRequestMatcher(new ServiceProperties());

	@Test
	void constructorWhenServicePropertiesNullThenException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new CasGatewayResolverRequestMatcher(null))
			.withMessage("serviceProperties cannot be null");
	}

	@Test
	void matchesWhenAlreadyGatewayedThenReturnsFalse() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.getSession().setAttribute("_const_cas_gateway_", "yes");
		boolean matches = this.matcher.matches(request);
		assertThat(matches).isFalse();
	}

	@Test
	void matchesWhenNotGatewayedThenReturnsTrue() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		boolean matches = this.matcher.matches(request);
		assertThat(matches).isTrue();
	}

	@Test
	void matchesWhenNoSessionThenReturnsTrue() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setSession(null);
		boolean matches = this.matcher.matches(request);
		assertThat(matches).isTrue();
	}

	@Test
	void matchesWhenNotGatewayedAndCheckedAgainThenSavesAsGatewayedAndReturnsFalse() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		boolean matches = this.matcher.matches(request);
		boolean secondMatch = this.matcher.matches(request);
		assertThat(matches).isTrue();
		assertThat(secondMatch).isFalse();
	}

}
