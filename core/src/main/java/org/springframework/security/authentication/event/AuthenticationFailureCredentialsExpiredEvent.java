/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.event;

import java.io.Serial;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;

/**
 * Application event which indicates authentication failure due to the user's credentials
 * having expired.
 *
 * @author Ben Alex
 */
public class AuthenticationFailureCredentialsExpiredEvent extends AbstractAuthenticationFailureEvent {

	@Serial
	private static final long serialVersionUID = -7595086332769705203L;

	public AuthenticationFailureCredentialsExpiredEvent(Authentication authentication,
			AuthenticationException exception) {
		super(authentication, exception);
	}

}
