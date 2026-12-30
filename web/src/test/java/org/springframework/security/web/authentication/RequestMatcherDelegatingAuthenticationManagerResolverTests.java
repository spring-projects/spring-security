/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication;

import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.mockito.Mockito.mock;
import static org.springframework.security.web.servlet.TestMockHttpServletRequests.get;
import static org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;

/**
 * Tests for {@link RequestMatcherDelegatingAuthenticationManagerResolverTests}
 *
 * @author Josh Cummings
 */
public class RequestMatcherDelegatingAuthenticationManagerResolverTests {

	private AuthenticationManager one = mock(AuthenticationManager.class);

	private AuthenticationManager two = mock(AuthenticationManager.class);

	@Test
	public void resolveWhenMatchesThenReturnsAuthenticationManager() {
		RequestMatcherDelegatingAuthenticationManagerResolver resolver = RequestMatcherDelegatingAuthenticationManagerResolver
			.builder()
			.add(pathPattern("/one/**"), this.one)
			.add(pathPattern("/two/**"), this.two)
			.build();

		MockHttpServletRequest request = get("/one/location").build();
		assertThat(resolver.resolve(request)).isEqualTo(this.one);
	}

	@Test
	public void resolveWhenDoesNotMatchThenReturnsDefaultAuthenticationManager() {
		RequestMatcherDelegatingAuthenticationManagerResolver resolver = RequestMatcherDelegatingAuthenticationManagerResolver
			.builder()
			.add(pathPattern("/one/**"), this.one)
			.add(pathPattern("/two/**"), this.two)
			.build();

		MockHttpServletRequest request = new MockHttpServletRequest("GET", "/wrong/location");
		AuthenticationManager authenticationManager = resolver.resolve(request);

		Authentication authentication = new TestingAuthenticationToken("principal", "creds");
		assertThatExceptionOfType(AuthenticationServiceException.class)
			.isThrownBy(() -> authenticationManager.authenticate(authentication));
	}

}
