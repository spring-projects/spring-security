/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.switchuser;

import java.io.Serial;

import org.jspecify.annotations.Nullable;

import org.springframework.security.authentication.event.AbstractAuthenticationEvent;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;

/**
 * Application event which indicates that a user context switch.
 *
 * @author Mark St.Godard
 */
public class AuthenticationSwitchUserEvent extends AbstractAuthenticationEvent {

	@Serial
	private static final long serialVersionUID = 6265996480231793939L;

	private final @Nullable UserDetails targetUser;

	/**
	 * Switch user context event constructor.
	 * @param authentication The current <code>Authentication</code> object
	 * @param targetUser The target user
	 */
	public AuthenticationSwitchUserEvent(Authentication authentication, @Nullable UserDetails targetUser) {
		super(authentication);
		this.targetUser = targetUser;
	}

	public @Nullable UserDetails getTargetUser() {
		return this.targetUser;
	}

}
