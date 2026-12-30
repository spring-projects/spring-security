/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

/**
 * The LDAP authentication provider package. Interfaces are provided for both
 * authentication and retrieval of user roles from an LDAP server.
 * <p>
 * The main provider class is <tt>LdapAuthenticationProvider</tt>. This is configured with
 * an <tt>LdapAuthenticator</tt> instance and an <tt>LdapAuthoritiesPopulator</tt>. The
 * latter is used to obtain the list of roles for the user.
 */
@NullMarked
package org.springframework.security.ldap.authentication;

import org.jspecify.annotations.NullMarked;
