/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization.method;

import org.aopalliance.intercept.MethodInterceptor;

import org.springframework.aop.PointcutAdvisor;
import org.springframework.aop.framework.AopInfrastructureBean;
import org.springframework.core.Ordered;

/**
 * An interface that indicates method security advice.
 *
 * @author Josh Cummings
 * @since 6.3
 * @see AuthorizationManagerBeforeMethodInterceptor
 * @see AuthorizationManagerAfterMethodInterceptor
 * @see PreFilterAuthorizationMethodInterceptor
 * @see PostFilterAuthorizationMethodInterceptor
 */
public interface AuthorizationAdvisor extends Ordered, MethodInterceptor, PointcutAdvisor, AopInfrastructureBean {

}
