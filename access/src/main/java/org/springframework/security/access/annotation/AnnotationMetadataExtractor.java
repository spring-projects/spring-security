/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.annotation;

import java.lang.annotation.Annotation;
import java.util.Collection;

import org.springframework.security.access.ConfigAttribute;

/**
 * Strategy to process a custom security annotation to extract the relevant
 * {@code ConfigAttribute}s for securing a method.
 * <p>
 * Used by {@code SecuredAnnotationSecurityMetadataSource}.
 *
 * @author Luke Taylor
 * @deprecated Used only by now-deprecated classes. Consider
 * {@link org.springframework.security.authorization.method.SecuredAuthorizationManager}
 * for `@Secured` methods.
 */
@Deprecated
public interface AnnotationMetadataExtractor<A extends Annotation> {

	Collection<? extends ConfigAttribute> extractAttributes(A securityAnnotation);

}
