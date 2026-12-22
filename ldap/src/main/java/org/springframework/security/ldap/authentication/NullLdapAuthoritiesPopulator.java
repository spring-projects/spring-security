/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.ldap.authentication;

import java.util.Collection;

import org.springframework.ldap.core.DirContextOperations;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.ldap.userdetails.LdapAuthoritiesPopulator;

/**
 * A {@link LdapAuthoritiesPopulator} which always returns an empty collection of
 * authorities.
 *
 * @author Luke Taylor
 * @since 3.0
 */
public final class NullLdapAuthoritiesPopulator implements LdapAuthoritiesPopulator {

	@Override
	public Collection<GrantedAuthority> getGrantedAuthorities(DirContextOperations userDetails, String username) {
		return AuthorityUtils.NO_AUTHORITIES;
	}

}
