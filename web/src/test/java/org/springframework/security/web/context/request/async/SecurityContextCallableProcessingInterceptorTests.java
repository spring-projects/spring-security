/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.context.request.async;

import java.util.concurrent.Callable;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.context.request.NativeWebRequest;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * @author Rob Winch
 *
 */
@ExtendWith(MockitoExtension.class)
public class SecurityContextCallableProcessingInterceptorTests {

	@Mock
	private SecurityContext securityContext;

	@Mock
	private Callable<?> callable;

	@Mock
	private NativeWebRequest webRequest;

	@AfterEach
	public void clearSecurityContext() {
		SecurityContextHolder.clearContext();
	}

	@Test
	public void constructorNull() {
		assertThatIllegalArgumentException().isThrownBy(() -> new SecurityContextCallableProcessingInterceptor(null));
	}

	@Test
	public void currentSecurityContext() throws Exception {
		SecurityContextCallableProcessingInterceptor interceptor = new SecurityContextCallableProcessingInterceptor();
		SecurityContextHolder.setContext(this.securityContext);
		interceptor.beforeConcurrentHandling(this.webRequest, this.callable);
		SecurityContextHolder.clearContext();
		interceptor.preProcess(this.webRequest, this.callable);
		assertThat(SecurityContextHolder.getContext()).isSameAs(this.securityContext);
		interceptor.postProcess(this.webRequest, this.callable, null);
		assertThat(SecurityContextHolder.getContext()).isNotSameAs(this.securityContext);
	}

	@Test
	public void specificSecurityContext() throws Exception {
		SecurityContextCallableProcessingInterceptor interceptor = new SecurityContextCallableProcessingInterceptor(
				this.securityContext);
		interceptor.preProcess(this.webRequest, this.callable);
		assertThat(SecurityContextHolder.getContext()).isSameAs(this.securityContext);
		interceptor.postProcess(this.webRequest, this.callable, null);
		assertThat(SecurityContextHolder.getContext()).isNotSameAs(this.securityContext);
	}

}
