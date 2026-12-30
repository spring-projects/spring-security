/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authorization;

import java.io.Serial;
import java.util.Collection;

import org.springframework.security.core.GrantedAuthority;

/**
 * Represents an {@link AuthorizationDecision} based on a collection of authorities.
 *
 * @author Marcus Da Coregio
 * @since 5.6
 */
public class AuthorityAuthorizationDecision extends AuthorizationDecision {

	@Serial
	private static final long serialVersionUID = -8338309042331376592L;

	private final Collection<GrantedAuthority> authorities;

	public AuthorityAuthorizationDecision(boolean granted, Collection<GrantedAuthority> authorities) {
		super(granted);
		this.authorities = authorities;
	}

	public Collection<GrantedAuthority> getAuthorities() {
		return this.authorities;
	}

	@Override
	public String toString() {
		return getClass().getSimpleName() + " [" + "granted=" + isGranted() + ", authorities=" + this.authorities + ']';
	}

}
