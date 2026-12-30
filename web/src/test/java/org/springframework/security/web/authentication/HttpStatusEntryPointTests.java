/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.AuthenticationException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @author Rob Winch
 * @since 4.0
 */
public class HttpStatusEntryPointTests {

	MockHttpServletRequest request;

	MockHttpServletResponse response;

	AuthenticationException authException;

	HttpStatusEntryPoint entryPoint;

	@SuppressWarnings("serial")
	@BeforeEach
	public void setup() {
		this.request = new MockHttpServletRequest();
		this.response = new MockHttpServletResponse();
		this.authException = new AuthenticationException("") {
		};
		this.entryPoint = new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED);
	}

	@Test
	public void constructorNullStatus() {
		assertThatIllegalArgumentException().isThrownBy(() -> new HttpStatusEntryPoint(null));
	}

	@Test
	public void unauthorized() throws Exception {
		this.entryPoint.commence(this.request, this.response, this.authException);
		assertThat(this.response.getStatus()).isEqualTo(HttpStatus.UNAUTHORIZED.value());
	}

}
