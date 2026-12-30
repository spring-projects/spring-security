/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.prepost;

import org.springframework.security.access.ConfigAttribute;

/**
 * Marker interface for attributes which are created from combined @PostFilter
 * and @PostAuthorize annotations.
 * <p>
 * Consumed by a {@link PostInvocationAuthorizationAdvice}.
 *
 * @author Luke Taylor
 * @since 3.0
 * @deprecated Use
 * {@link org.springframework.security.authorization.method.AuthorizationManagerAfterMethodInterceptor}
 * instead
 */
@Deprecated
public interface PostInvocationAttribute extends ConfigAttribute {

}
