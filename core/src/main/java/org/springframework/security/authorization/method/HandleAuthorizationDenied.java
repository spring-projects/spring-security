/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Annotation for specifying handling behavior when an authorization denied happens in
 * method security or an
 * {@link org.springframework.security.authorization.AuthorizationDeniedException} is
 * thrown during method invocation.
 *
 * @author Marcus da Coregio
 * @author Evgeniy Cheban
 * @since 6.3
 * @see AuthorizationManagerAfterMethodInterceptor
 * @see AuthorizationManagerBeforeMethodInterceptor
 */
@Target({ ElementType.METHOD, ElementType.TYPE })
@Retention(RetentionPolicy.RUNTIME)
@Inherited
@Documented
public @interface HandleAuthorizationDenied {

	/**
	 * The {@link MethodAuthorizationDeniedHandler} used to handle denied authorization
	 * results.
	 * @return
	 */
	Class<? extends MethodAuthorizationDeniedHandler> handlerClass() default ThrowingMethodAuthorizationDeniedHandler.class;

	/**
	 * Specifies a {@link MethodAuthorizationDeniedHandler} bean name to be used to handle
	 * denied method invocation.
	 * @return the {@link MethodAuthorizationDeniedHandler} bean name to be used to handle
	 * denied method invocation
	 * @since 7.1
	 */
	String handler() default "";

}
