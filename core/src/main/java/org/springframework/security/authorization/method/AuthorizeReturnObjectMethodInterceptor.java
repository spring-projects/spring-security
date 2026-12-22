/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import java.lang.reflect.Method;
import java.util.function.Predicate;

import org.aopalliance.aop.Advice;
import org.aopalliance.intercept.MethodInvocation;
import org.jspecify.annotations.Nullable;

import org.springframework.aop.Pointcut;
import org.springframework.aop.support.Pointcuts;
import org.springframework.aop.support.StaticMethodMatcherPointcut;
import org.springframework.security.authorization.AuthorizationProxyFactory;
import org.springframework.util.Assert;
import org.springframework.util.ClassUtils;

/**
 * A method interceptor that applies the given {@link AuthorizationProxyFactory} to any
 * return value annotated with {@link AuthorizeReturnObject}.
 *
 * @author Josh Cummings
 * @since 6.3
 * @see AuthorizationAdvisorProxyFactory
 */
public final class AuthorizeReturnObjectMethodInterceptor implements AuthorizationAdvisor {

	@SuppressWarnings("NullAway.Init")
	private @Nullable AuthorizationProxyFactory authorizationProxyFactory;

	private Pointcut pointcut = Pointcuts.intersection(
			new MethodReturnTypePointcut(Predicate.not(ClassUtils::isVoidType)),
			AuthorizationMethodPointcuts.forAnnotations(AuthorizeReturnObject.class));

	private int order = AuthorizationInterceptorsOrder.SECURE_RESULT.getOrder();

	/**
	 * Construct the interceptor.
	 *
	 * <p>
	 * Using this constructor requires you to specify
	 * {@link #setAuthorizationProxyFactory}
	 * </p>
	 * @since 6.5
	 */
	public AuthorizeReturnObjectMethodInterceptor() {

	}

	public AuthorizeReturnObjectMethodInterceptor(AuthorizationProxyFactory authorizationProxyFactory) {
		Assert.notNull(authorizationProxyFactory, "authorizationProxyFactory cannot be null");
		this.authorizationProxyFactory = authorizationProxyFactory;
	}

	@Override
	public @Nullable Object invoke(MethodInvocation mi) throws Throwable {
		Object result = mi.proceed();
		if (result == null) {
			return null;
		}
		Assert.notNull(this.authorizationProxyFactory, "authorizationProxyFactory cannot be null");
		return this.authorizationProxyFactory.proxy(result);
	}

	/**
	 * Use this {@link AuthorizationProxyFactory}.
	 * @param authorizationProxyFactory the proxy factory to use
	 * @since 6.5
	 */
	public void setAuthorizationProxyFactory(AuthorizationProxyFactory authorizationProxyFactory) {
		Assert.notNull(authorizationProxyFactory, "authorizationProxyFactory cannot be null");
		this.authorizationProxyFactory = authorizationProxyFactory;
	}

	@Override
	public int getOrder() {
		return this.order;
	}

	public void setOrder(int order) {
		this.order = order;
	}

	/**
	 * {@inheritDoc}
	 */
	@Override
	public Pointcut getPointcut() {
		return this.pointcut;
	}

	public void setPointcut(Pointcut pointcut) {
		this.pointcut = pointcut;
	}

	@Override
	public Advice getAdvice() {
		return this;
	}

	@Override
	public boolean isPerInstance() {
		return true;
	}

	static final class MethodReturnTypePointcut extends StaticMethodMatcherPointcut {

		private final Predicate<Class<?>> returnTypeMatches;

		MethodReturnTypePointcut(Predicate<Class<?>> returnTypeMatches) {
			this.returnTypeMatches = returnTypeMatches;
		}

		@Override
		public boolean matches(Method method, Class<?> targetClass) {
			return this.returnTypeMatches.test(method.getReturnType());
		}

	}

}
