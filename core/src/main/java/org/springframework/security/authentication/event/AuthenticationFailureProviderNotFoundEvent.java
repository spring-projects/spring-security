/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.event;

import java.io.Serial;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;

/**
 * Application event which indicates authentication failure due to there being no
 * registered <code>AuthenticationProvider</code> that can process the request.
 *
 * @author Ben Alex
 */
public class AuthenticationFailureProviderNotFoundEvent extends AbstractAuthenticationFailureEvent {

	@Serial
	private static final long serialVersionUID = 9122219669183263487L;

	public AuthenticationFailureProviderNotFoundEvent(Authentication authentication,
			AuthenticationException exception) {
		super(authentication, exception);
	}

}
