/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import org.jspecify.annotations.Nullable;

/**
 * A factory for wrapping arbitrary objects in authorization-related advice.
 *
 * @author Josh Cummings
 * @author daewon kim
 * @since 6.3
 * @see org.springframework.security.authorization.method.AuthorizationAdvisorProxyFactory
 */
public interface AuthorizationProxyFactory {

	/**
	 * Wrap the given {@code object} in authorization-related advice.
	 *
	 * <p>
	 * Please check the implementation for which kinds of objects it supports.
	 * @param <T> the type of the object being proxied
	 * @param object the object to proxy
	 * @return the proxied object
	 * @throws org.springframework.aop.framework.AopConfigException if a proxy cannot be
	 * created
	 */
	<T> @Nullable T proxy(@Nullable T object);

}
