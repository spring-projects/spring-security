/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.ldap;

import javax.naming.ldap.LdapName;

/**
 * Constructs an Ldap Distinguished Name from a username.
 *
 * @author Luke Taylor
 */
public interface LdapUsernameToDnMapper {

	LdapName buildLdapName(String username);

}
