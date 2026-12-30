/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.session;

import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.assertj.core.api.Assertions.assertThat;

class ForceEagerSessionCreationFilterTests {

	@Test
	void createsSession() throws Exception {
		ForceEagerSessionCreationFilter filter = new ForceEagerSessionCreationFilter();
		MockHttpServletRequest request = new MockHttpServletRequest();
		MockFilterChain chain = new MockFilterChain();

		filter.doFilter(request, new MockHttpServletResponse(), chain);

		assertThat(request.getSession(false)).isNotNull();
		assertThat(chain.getRequest()).isEqualTo(request);
	}

}
