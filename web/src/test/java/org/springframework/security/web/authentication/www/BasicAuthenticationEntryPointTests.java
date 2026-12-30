/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.www;

import java.io.IOException;
import java.util.List;

import org.junit.jupiter.api.Test;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests {@link BasicAuthenticationEntryPoint}.
 *
 * @author Ben Alex
 * @author Andrey Litvitski
 */
public class BasicAuthenticationEntryPointTests {

	@Test
	public void testDetectsMissingRealmName() {
		BasicAuthenticationEntryPoint ep = new BasicAuthenticationEntryPoint();
		assertThatIllegalArgumentException().isThrownBy(ep::afterPropertiesSet)
			.withMessage("realmName must be specified");
	}

	@Test
	public void testGettersSetters() {
		BasicAuthenticationEntryPoint ep = new BasicAuthenticationEntryPoint();
		ep.setRealmName("realm");
		assertThat(ep.getRealmName()).isEqualTo("realm");
	}

	@Test
	public void testNormalOperation() throws Exception {
		BasicAuthenticationEntryPoint ep = new BasicAuthenticationEntryPoint();
		ep.setRealmName("hello");
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setRequestURI("/some_path");
		MockHttpServletResponse response = new MockHttpServletResponse();
		// ep.afterPropertiesSet();
		ep.commence(request, response, new DisabledException("These are the jokes kid"));
		assertThat(response.getStatus()).isEqualTo(401);
		assertThat(response.getErrorMessage()).isEqualTo(HttpStatus.UNAUTHORIZED.getReasonPhrase());
		assertThat(response.getHeader("WWW-Authenticate")).isEqualTo("Basic realm=\"hello\", charset=\"UTF-8\"");
	}

	// gh-13737
	@Test
	void commenceWhenResponseHasHeaderThenOverride() throws IOException {
		BasicAuthenticationEntryPoint ep = new BasicAuthenticationEntryPoint();
		ep.setRealmName("hello");
		MockHttpServletRequest request = new MockHttpServletRequest();
		request.setRequestURI("/some_path");
		MockHttpServletResponse response = new MockHttpServletResponse();
		response.setHeader(HttpHeaders.WWW_AUTHENTICATE, "Basic realm=\"test\"");
		ep.commence(request, response, new DisabledException("Disabled"));
		List<String> headers = response.getHeaders("WWW-Authenticate");
		assertThat(headers).hasSize(1);
		assertThat(headers.get(0)).isEqualTo("Basic realm=\"hello\", charset=\"UTF-8\"");
	}

	@Test
	void commenceWhenDefaultThenIncludesUtf8Charset() throws Exception {
		BasicAuthenticationEntryPoint entryPoint = new BasicAuthenticationEntryPoint();
		entryPoint.setRealmName("TestRealm");
		entryPoint.afterPropertiesSet();
		MockHttpServletRequest request = new MockHttpServletRequest();
		MockHttpServletResponse response = new MockHttpServletResponse();
		entryPoint.commence(request, response, new BadCredentialsException("test"));
		assertThat(response.getHeader("WWW-Authenticate")).isEqualTo("Basic realm=\"TestRealm\", charset=\"UTF-8\"");
	}

	@Test
	void commenceWhenCharsetIsNullThenOmitsCharset() throws Exception {
		BasicAuthenticationEntryPoint entryPoint = new BasicAuthenticationEntryPoint();
		entryPoint.setRealmName("TestRealm");
		entryPoint.setCharset(null);
		entryPoint.afterPropertiesSet();
		MockHttpServletRequest request = new MockHttpServletRequest();
		MockHttpServletResponse response = new MockHttpServletResponse();
		entryPoint.commence(request, response, new BadCredentialsException("test"));
		assertThat(response.getHeader("WWW-Authenticate")).isEqualTo("Basic realm=\"TestRealm\"");
	}

}
