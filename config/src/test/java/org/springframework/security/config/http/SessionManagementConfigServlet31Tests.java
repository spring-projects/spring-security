/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.http;

import jakarta.servlet.Filter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.config.util.InMemoryXmlApplicationContext;
import org.springframework.security.web.servlet.TestMockHttpServletRequests;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Rob Winch
 *
 */
public class SessionManagementConfigServlet31Tests {

	// @formatter:off
	private static final String XML_AUTHENTICATION_MANAGER = "<authentication-manager>"
			+ "  <authentication-provider>"
			+ "    <user-service>"
			+ "      <user name='user' password='{noop}password' authorities='ROLE_USER' />"
			+ "    </user-service>"
			+ "  </authentication-provider>"
			+ "</authentication-manager>";
	// @formatter:on

	MockHttpServletRequest request;

	MockHttpServletResponse response;

	MockFilterChain chain;

	ConfigurableApplicationContext context;

	Filter springSecurityFilterChain;

	@BeforeEach
	public void setup() {
		this.request = new MockHttpServletRequest();
		this.response = new MockHttpServletResponse();
		this.chain = new MockFilterChain();
	}

	@AfterEach
	public void teardown() {
		if (this.context != null) {
			this.context.close();
		}
	}

	@Test
	public void changeSessionIdThenPreserveParameters() throws Exception {
		MockHttpServletRequest request = TestMockHttpServletRequests.post("/login")
			.param("username", "user")
			.param("password", "password")
			.build();
		request.getSession();
		request.getSession().setAttribute("attribute1", "value1");
		String id = request.getSession().getId();
		request.setRequestedSessionId(id);
		// @formatter:off
		loadContext("<http>\n"
				+ "        <intercept-url pattern=\"/**\" access=\"authenticated\"/>\n"
				+ "        <form-login/>\n"
				+ "        <session-management/>\n"
				+ "        <csrf disabled='true'/>\n"
				+ "    </http>"
				+ XML_AUTHENTICATION_MANAGER);
		// @formatter:on
		this.springSecurityFilterChain.doFilter(request, this.response, this.chain);
		assertThat(request.getSession().getId()).isNotEqualTo(id);
		assertThat(request.getSession().getAttribute("attribute1")).isEqualTo("value1");
	}

	@Test
	public void changeSessionId() throws Exception {
		MockHttpServletRequest request = TestMockHttpServletRequests.post("/login")
			.param("username", "user")
			.param("password", "password")
			.build();
		request.getSession();
		String id = request.getSession().getId();
		request.setRequestedSessionId(id);
		// @formatter:off
		loadContext("<http>\n"
				+ "        <intercept-url pattern=\"/**\" access=\"authenticated\"/>\n"
				+ "        <form-login/>\n"
				+ "        <session-management session-fixation-protection='changeSessionId'/>\n"
				+ "        <csrf disabled='true'/>\n"
				+ "    </http>"
				+ XML_AUTHENTICATION_MANAGER);
		// @formatter:on
		this.springSecurityFilterChain.doFilter(request, this.response, this.chain);
		assertThat(request.getSession().getId()).isNotEqualTo(id);
	}

	private void loadContext(String context) {
		this.context = new InMemoryXmlApplicationContext(context);
		this.springSecurityFilterChain = this.context.getBean("springSecurityFilterChain", Filter.class);
	}

}
