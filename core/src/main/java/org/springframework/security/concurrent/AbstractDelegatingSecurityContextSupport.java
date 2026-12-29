/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.concurrent;

import java.util.concurrent.Callable;
import java.util.function.UnaryOperator;

import org.jspecify.annotations.Nullable;

import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.context.SecurityContextHolderStrategy;
import org.springframework.util.Assert;

/**
 * An internal support class that wraps {@link Callable} with
 * {@link DelegatingSecurityContextCallable} and {@link Runnable} with
 * {@link DelegatingSecurityContextRunnable}.
 *
 * @author Rob Winch
 * @since 3.2
 */
abstract class AbstractDelegatingSecurityContextSupport {

	private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
		.getContextHolderStrategy();

	private final @Nullable SecurityContext securityContext;

	private UnaryOperator<Runnable> runnableWrapper;

	private UnaryOperator<Callable<?>> callableWrapper;

	/**
	 * Creates a new {@link AbstractDelegatingSecurityContextSupport} that uses the
	 * specified {@link SecurityContext}.
	 * @param securityContext the {@link SecurityContext} to use for each
	 * {@link DelegatingSecurityContextRunnable} and each
	 * {@link DelegatingSecurityContextCallable} or null to default to the current
	 * {@link SecurityContext}.
	 */
	AbstractDelegatingSecurityContextSupport(@Nullable SecurityContext securityContext) {
		this.securityContext = securityContext;
		this.runnableWrapper = (delegate) -> DelegatingSecurityContextRunnable.create(delegate, this.securityContext,
				this.securityContextHolderStrategy);
		this.callableWrapper = (delegate) -> DelegatingSecurityContextCallable.create(delegate, this.securityContext,
				this.securityContextHolderStrategy);
	}

	void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
		Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy cannot be null");
		this.securityContextHolderStrategy = securityContextHolderStrategy;
	}

	protected final Runnable wrap(Runnable delegate) {
		return this.runnableWrapper.apply(delegate);
	}

	@SuppressWarnings("unchecked")
	protected final <T> Callable<T> wrap(Callable<T> delegate) {
		return (Callable<T>) this.callableWrapper.apply(delegate);
	}

	void setRunnableWrapper(UnaryOperator<Runnable> runnableWrapper) {
		this.runnableWrapper = runnableWrapper;
	}

	void setCallableWrapper(UnaryOperator<Callable<?>> callableWrapper) {
		this.callableWrapper = callableWrapper;
	}

}
