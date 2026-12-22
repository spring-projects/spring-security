/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access.hierarchicalroles;

import java.util.Collection;

import org.springframework.security.core.GrantedAuthority;

/**
 * A {@link RoleHierarchy} that performs no mapping, returning the given authorities
 * unchanged.
 *
 * @author Luke Taylor
 * @since 3.0
 */
public final class NullRoleHierarchy implements RoleHierarchy {

	@Override
	public Collection<? extends GrantedAuthority> getReachableGrantedAuthorities(
			Collection<? extends GrantedAuthority> authorities) {
		return authorities;
	}

}
