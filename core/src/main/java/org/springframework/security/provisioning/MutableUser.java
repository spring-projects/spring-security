/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.provisioning;

import java.util.Collection;

import org.jspecify.annotations.Nullable;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;

/**
 * A {@link MutableUserDetails} implementation that delegates to another
 * {@link UserDetails}.
 *
 * @author Luke Taylor
 * @since 3.1
 */
class MutableUser implements MutableUserDetails {

	private static final long serialVersionUID = 620L;

	private @Nullable String password;

	private final UserDetails delegate;

	MutableUser(UserDetails user) {
		this.delegate = user;
		this.password = user.getPassword();
	}

	@Override
	public @Nullable String getPassword() {
		return this.password;
	}

	@Override
	public void setPassword(@Nullable String password) {
		this.password = password;
	}

	@Override
	public Collection<? extends GrantedAuthority> getAuthorities() {
		return this.delegate.getAuthorities();
	}

	@Override
	public String getUsername() {
		return this.delegate.getUsername();
	}

	@Override
	public boolean isAccountNonExpired() {
		return this.delegate.isAccountNonExpired();
	}

	@Override
	public boolean isAccountNonLocked() {
		return this.delegate.isAccountNonLocked();
	}

	@Override
	public boolean isCredentialsNonExpired() {
		return this.delegate.isCredentialsNonExpired();
	}

	@Override
	public boolean isEnabled() {
		return this.delegate.isEnabled();
	}

}
