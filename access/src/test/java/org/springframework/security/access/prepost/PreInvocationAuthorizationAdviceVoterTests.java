/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.prepost;

import org.aopalliance.intercept.MethodInvocation;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.aop.ProxyMethodInvocation;
import org.springframework.security.access.intercept.aspectj.MethodInvocationAdapter;

import static org.assertj.core.api.Assertions.assertThat;

@ExtendWith(MockitoExtension.class)
@SuppressWarnings("deprecation")
public class PreInvocationAuthorizationAdviceVoterTests {

	@Mock
	private PreInvocationAuthorizationAdvice authorizationAdvice;

	private PreInvocationAuthorizationAdviceVoter voter;

	@BeforeEach
	public void setUp() {
		this.voter = new PreInvocationAuthorizationAdviceVoter(this.authorizationAdvice);
	}

	@Test
	public void supportsMethodInvocation() {
		assertThat(this.voter.supports(MethodInvocation.class)).isTrue();
	}

	// SEC-2031
	@Test
	public void supportsProxyMethodInvocation() {
		assertThat(this.voter.supports(ProxyMethodInvocation.class)).isTrue();
	}

	@Test
	public void supportsMethodInvocationAdapter() {
		assertThat(this.voter.supports(MethodInvocationAdapter.class)).isTrue();
	}

}
