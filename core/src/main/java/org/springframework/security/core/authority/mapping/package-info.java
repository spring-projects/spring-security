/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

/**
 * Strategies for mapping a list of attributes (such as roles or LDAP groups) to a list of
 * {@code GrantedAuthority}s.
 * <p>
 * Provides a layer of indirection between a security data repository and the logical
 * authorities required within an application.
 */
@NullMarked
package org.springframework.security.core.authority.mapping;

import org.jspecify.annotations.NullMarked;
