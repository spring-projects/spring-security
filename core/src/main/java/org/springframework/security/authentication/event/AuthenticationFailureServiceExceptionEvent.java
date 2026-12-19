/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.event;

import java.io.Serial;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;

/**
 * Application event which indicates authentication failure due to there being a problem
 * internal to the <code>AuthenticationManager</code>.
 *
 * @author Ben Alex
 */
public class AuthenticationFailureServiceExceptionEvent extends AbstractAuthenticationFailureEvent {

	@Serial
	private static final long serialVersionUID = 5580062757249390756L;

	public AuthenticationFailureServiceExceptionEvent(Authentication authentication,
			AuthenticationException exception) {
		super(authentication, exception);
	}

}
