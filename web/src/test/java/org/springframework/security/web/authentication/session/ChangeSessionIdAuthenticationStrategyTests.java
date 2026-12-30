/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.session;

import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 *
 */
public class ChangeSessionIdAuthenticationStrategyTests {

	@Test
	public void applySessionFixation() {
		MockHttpServletRequest request = new MockHttpServletRequest();
		String id = request.getSession().getId();
		new ChangeSessionIdAuthenticationStrategy().applySessionFixation(request);
		assertThat(request.getSession().getId()).isNotEqualTo(id);
	}

}
