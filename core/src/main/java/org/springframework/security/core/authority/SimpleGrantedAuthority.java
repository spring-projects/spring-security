/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.core.authority;

import org.jspecify.annotations.Nullable;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.util.Assert;

/**
 * Basic concrete implementation of a {@link GrantedAuthority}.
 *
 * <p>
 * Stores a {@code String} representation of an authority granted to the
 * {@link org.springframework.security.core.Authentication Authentication} object.
 *
 * @author Luke Taylor
 * @author Yanming Zhou
 */
public final class SimpleGrantedAuthority implements GrantedAuthority {

	private static final long serialVersionUID = 620L;

	private final String role;

	/**
	 * Constructs a {@code SimpleGrantedAuthority} using the provided authority.
	 * @param authority The provided authority, including any prefix; for example,
	 * {@code ROLE_ADMIN}
	 */
	public SimpleGrantedAuthority(String authority) {
		Assert.hasText(authority, "A granted authority textual representation is required");
		this.role = authority;
	}

	@Override
	public String getAuthority() {
		return this.role;
	}

	@Override
	public boolean equals(@Nullable Object obj) {
		if (this == obj) {
			return true;
		}
		if (obj instanceof SimpleGrantedAuthority sga) {
			return this.role.equals(sga.getAuthority());
		}
		return false;
	}

	@Override
	public int hashCode() {
		return this.role.hashCode();
	}

	@Override
	public String toString() {
		return this.role;
	}

}
