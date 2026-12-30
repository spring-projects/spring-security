/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import java.lang.reflect.Method;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.aopalliance.intercept.MethodInvocation;
import org.jspecify.annotations.Nullable;

import org.springframework.core.MethodClassKey;
import org.springframework.security.authorization.AuthorizationManager;

/**
 * For internal use only, as this contract is likely to change.
 *
 * @author Evgeniy Cheban
 */
abstract class AbstractAuthorizationManagerRegistry {

	static final AuthorizationManager<MethodInvocation> NULL_MANAGER = (a, o) -> null;

	private final Map<MethodClassKey, AuthorizationManager<MethodInvocation>> cachedManagers = new ConcurrentHashMap<>();

	/**
	 * Returns an {@link AuthorizationManager} for the {@link MethodInvocation}.
	 * @param methodInvocation the {@link MethodInvocation} to use
	 * @return an {@link AuthorizationManager} to use
	 */
	final AuthorizationManager<MethodInvocation> getManager(MethodInvocation methodInvocation) {
		Method method = methodInvocation.getMethod();
		Object target = methodInvocation.getThis();
		Class<?> targetClass = (target != null) ? target.getClass() : null;
		MethodClassKey cacheKey = new MethodClassKey(method, targetClass);
		return this.cachedManagers.computeIfAbsent(cacheKey, (k) -> resolveManager(method, targetClass));
	}

	/**
	 * Subclasses should implement this method to provide the non-null
	 * {@link AuthorizationManager} for the method and the target class.
	 * @param method the method
	 * @param targetClass the target class
	 * @return the non-null {@link AuthorizationManager}
	 */
	abstract AuthorizationManager<MethodInvocation> resolveManager(Method method, @Nullable Class<?> targetClass);

}
