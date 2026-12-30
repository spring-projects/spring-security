/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import org.aopalliance.intercept.MethodInvocation;
import org.jspecify.annotations.Nullable;

import org.springframework.security.authorization.AuthorizationDeniedException;
import org.springframework.security.authorization.AuthorizationResult;

/**
 * An implementation of {@link MethodAuthorizationDeniedHandler} that return {@code null}.
 *
 * @author Heejong Yoon
 * @since 6.5.0
 */
public final class NullReturningMethodAuthorizationDeniedHandler implements MethodAuthorizationDeniedHandler {

	@Override
	public @Nullable Object handleDeniedInvocation(MethodInvocation methodInvocation,
			AuthorizationResult authorizationResult) {
		if (authorizationResult instanceof AuthorizationDeniedException exception) {
			throw exception;
		}
		return null;
	}

	@Override
	public @Nullable Object handleDeniedInvocationResult(MethodInvocationResult methodInvocationResult,
			AuthorizationResult authorizationResult) {
		if (authorizationResult instanceof AuthorizationDeniedException exception) {
			throw exception;
		}
		return null;
	}

}
