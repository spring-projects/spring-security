/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import org.springframework.aop.Advisor;

/**
 * Ordering of Spring Security's authorization {@link Advisor}s.
 *
 * @author Josh Cummings
 * @since 5.6
 * @see PreAuthorizeAuthorizationManager
 * @see PostAuthorizeAuthorizationManager
 * @see SecuredAuthorizationManager
 * @see Jsr250AuthorizationManager
 */
public enum AuthorizationInterceptorsOrder {

	FIRST(Integer.MIN_VALUE),

	/**
	 * The order for the {@link PreFilterAuthorizationMethodInterceptor}.
	 */
	PRE_FILTER,

	PRE_AUTHORIZE,

	SECURED,

	JSR250,

	SECURE_RESULT(450),

	POST_AUTHORIZE(500),

	/**
	 * The order for the {@link PostFilterAuthorizationMethodInterceptor}.
	 */
	POST_FILTER(600),

	LAST(Integer.MAX_VALUE);

	private static final int INTERVAL = 100;

	private final int order;

	AuthorizationInterceptorsOrder() {
		this.order = ordinal() * INTERVAL;
	}

	AuthorizationInterceptorsOrder(int order) {
		this.order = order;
	}

	public int getOrder() {
		return this.order;
	}

}
