/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import org.aopalliance.intercept.MethodInvocation;
import org.jspecify.annotations.Nullable;

import org.springframework.util.Assert;

/**
 * A context object that contains a {@link MethodInvocation} and the result of that
 * {@link MethodInvocation}.
 *
 * @author Josh Cummings
 * @since 5.6
 */
public class MethodInvocationResult {

	private final MethodInvocation methodInvocation;

	private final @Nullable Object result;

	/**
	 * Construct a {@link MethodInvocationResult} with the provided parameters.
	 * @param methodInvocation the already-invoked {@link MethodInvocation}
	 * @param result the value returned from the {@link MethodInvocation}
	 */
	public MethodInvocationResult(MethodInvocation methodInvocation, @Nullable Object result) {
		Assert.notNull(methodInvocation, "methodInvocation cannot be null");
		this.methodInvocation = methodInvocation;
		this.result = result;
	}

	/**
	 * Return the already-invoked {@link MethodInvocation}.
	 * @return the already-invoked {@link MethodInvocation}
	 */
	public MethodInvocation getMethodInvocation() {
		return this.methodInvocation;
	}

	/**
	 * Return the result of the already-invoked {@link MethodInvocation}.
	 * @return the result
	 */
	public @Nullable Object getResult() {
		return this.result;
	}

}
