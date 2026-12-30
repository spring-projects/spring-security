/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication;

import org.springframework.security.core.GrantedAuthority;

/**
 * Used for testing when a {@link GrantedAuthority} might not be equal, but the
 * {@link #getAuthority()} is.
 *
 * @author Rob Winch
 * @since 7.0
 */
@SuppressWarnings("serial")
public class DefaultEqualsGrantedAuthority implements GrantedAuthority {

	public static final String AUTHORITY = "CUSTOM_AUTHORITY";

	@Override
	public String getAuthority() {
		return AUTHORITY;
	}

}
