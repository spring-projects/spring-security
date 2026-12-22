/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.event;

import java.io.Serial;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;

/**
 * Application event which indicates authentication failure due to the user's account
 * having expired.
 *
 * @author Ben Alex
 */
public class AuthenticationFailureExpiredEvent extends AbstractAuthenticationFailureEvent {

	@Serial
	private static final long serialVersionUID = -8437264795214121718L;

	public AuthenticationFailureExpiredEvent(Authentication authentication, AuthenticationException exception) {
		super(authentication, exception);
	}

}
