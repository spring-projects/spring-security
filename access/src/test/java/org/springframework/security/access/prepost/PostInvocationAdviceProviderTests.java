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
public class PostInvocationAdviceProviderTests {

	@Mock
	private PostInvocationAuthorizationAdvice authorizationAdvice;

	private PostInvocationAdviceProvider postInvocationAdviceProvider;

	@BeforeEach
	public void setUp() {
		this.postInvocationAdviceProvider = new PostInvocationAdviceProvider(this.authorizationAdvice);
	}

	@Test
	public void supportsMethodInvocation() {
		assertThat(this.postInvocationAdviceProvider.supports(MethodInvocation.class)).isTrue();
	}

	@Test
	public void supportsProxyMethodInvocation() {
		assertThat(this.postInvocationAdviceProvider.supports(ProxyMethodInvocation.class)).isTrue();
	}

	@Test
	public void supportsMethodInvocationAdapter() {
		assertThat(this.postInvocationAdviceProvider.supports(MethodInvocationAdapter.class)).isTrue();
	}

}
