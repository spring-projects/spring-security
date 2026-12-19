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
 * being disabled.
 *
 * @author Ben Alex
 */
public class AuthenticationFailureDisabledEvent extends AbstractAuthenticationFailureEvent {

	@Serial
	private static final long serialVersionUID = 8037552364666766279L;

	public AuthenticationFailureDisabledEvent(Authentication authentication, AuthenticationException exception) {
		super(authentication, exception);
	}

}
