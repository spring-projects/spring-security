/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import org.junit.jupiter.api.Test;

import org.springframework.security.authorization.AuthorizationDeniedException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link NullReturningMethodAuthorizationDeniedHandler}.
 *
 * @author Heejong Yoon
 */
class NullReturningMethodAuthorizationDeniedHandlerTests {

	@Test
	void handleNullReturningMethod() {
		assertThat(new NullReturningMethodAuthorizationDeniedHandler().handleDeniedInvocation(null, null)).isNull();
	}

	@Test
	void handleNullReturningMethodWithException() {
		assertThatExceptionOfType(AuthorizationDeniedException.class)
			.isThrownBy(() -> new NullReturningMethodAuthorizationDeniedHandler().handleDeniedInvocation(null,
					new AuthorizationDeniedException("test")));
	}

	@Test
	void handleNullReturningMethodWithInvocationResult() {
		assertThat(new NullReturningMethodAuthorizationDeniedHandler().handleDeniedInvocationResult(null, null))
			.isNull();
	}

	@Test
	void handleNullReturningMethodWithInvocationResultWithException() {
		assertThatExceptionOfType(AuthorizationDeniedException.class)
			.isThrownBy(() -> new NullReturningMethodAuthorizationDeniedHandler().handleDeniedInvocationResult(null,
					new AuthorizationDeniedException("test")));
	}

}
