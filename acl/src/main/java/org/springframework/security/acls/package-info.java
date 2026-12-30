/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

/**
 * The Spring Security ACL package which implements instance-based security for domain
 * objects.
 * <p>
 * Consider using the annotation based approach ({@code @PreAuthorize},
 * {@code @PostFilter} annotations) combined with a
 * {@link org.springframework.security.acls.AclPermissionEvaluator} in preference to the
 * older and more verbose attribute/voter/after-invocation approach from versions before
 * Spring Security 3.0.
 */
@NullMarked
package org.springframework.security.acls;

import org.jspecify.annotations.NullMarked;
