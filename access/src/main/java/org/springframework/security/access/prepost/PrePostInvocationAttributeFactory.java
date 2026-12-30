/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.prepost;

import org.jspecify.annotations.Nullable;

import org.springframework.aop.framework.AopInfrastructureBean;
import org.springframework.security.authorization.AuthorizationManager;

/**
 * A factory for creating {@link PreInvocationAttribute}s and
 * {@link PostInvocationAttribute}s.
 *
 * @author Luke Taylor
 * @since 3.0
 * @see org.springframework.security.authorization.method.AuthorizationManagerBeforeMethodInterceptor
 * @see org.springframework.security.authorization.method.AuthorizationManagerAfterMethodInterceptor
 * @deprecated Use delegation with {@link AuthorizationManager}
 */
@Deprecated
public interface PrePostInvocationAttributeFactory extends AopInfrastructureBean {

	PreInvocationAttribute createPreInvocationAttribute(@Nullable String preFilterAttribute,
			@Nullable String filterObject, @Nullable String preAuthorizeAttribute);

	PostInvocationAttribute createPostInvocationAttribute(@Nullable String postFilterAttribute,
			@Nullable String postAuthorizeAttribute);

}
