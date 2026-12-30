/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Wraps Spring Security method authorization advice around the return object of any
 * method this annotation is applied to.
 *
 * <p>
 * Placing this at the class level is semantically identical to placing it on each method
 * in that class.
 * </p>
 *
 * @author Josh Cummings
 * @since 6.3
 * @see AuthorizeReturnObjectMethodInterceptor
 */
@Retention(RetentionPolicy.RUNTIME)
@Target({ ElementType.TYPE, ElementType.METHOD })
public @interface AuthorizeReturnObject {

}
