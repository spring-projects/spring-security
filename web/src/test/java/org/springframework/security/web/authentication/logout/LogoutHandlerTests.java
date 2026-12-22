/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.logout;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.firewall.DefaultHttpFirewall;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.web.servlet.TestMockHttpServletRequests.get;
import static org.springframework.security.web.servlet.TestMockHttpServletRequests.post;

/**
 * @author Luke Taylor
 */
public class LogoutHandlerTests {

	LogoutFilter filter;

	@BeforeEach
	public void setUp() {
		this.filter = new LogoutFilter("/success", new SecurityContextLogoutHandler());
	}

	@Test
	public void testRequiresLogoutUrlWorksWithPathParams() {
		MockHttpServletRequest request = post().requestUri("/context", "/logout;someparam=blah", null)
			.queryString("otherparam=blah")
			.build();
		MockHttpServletResponse response = new MockHttpServletResponse();
		DefaultHttpFirewall fw = new DefaultHttpFirewall();
		assertThat(this.filter.requiresLogout(fw.getFirewalledRequest(request), response)).isTrue();
	}

	@Test
	public void testRequiresLogoutUrlWorksWithQueryParams() {
		MockHttpServletRequest request = get().requestUri("/context", "/logout", null)
			.queryString("otherparam=blah")
			.build();
		MockHttpServletResponse response = new MockHttpServletResponse();
		assertThat(this.filter.requiresLogout(request, response)).isTrue();
	}

}
