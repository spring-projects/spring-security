/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.event;

import java.io.Serial;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;

/**
 * Application event which indicates authentication failure due to invalid credentials
 * being presented.
 *
 * @author Ben Alex
 */
public class AuthenticationFailureBadCredentialsEvent extends AbstractAuthenticationFailureEvent {

	@Serial
	private static final long serialVersionUID = -5245144711561130379L;

	public AuthenticationFailureBadCredentialsEvent(Authentication authentication, AuthenticationException exception) {
		super(authentication, exception);
	}

}
