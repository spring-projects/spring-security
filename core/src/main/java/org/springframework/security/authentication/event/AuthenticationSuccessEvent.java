/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.event;

import java.io.Serial;

import org.springframework.security.core.Authentication;

/**
 * Application event which indicates successful authentication.
 *
 * @author Ben Alex
 */
public class AuthenticationSuccessEvent extends AbstractAuthenticationEvent {

	@Serial
	private static final long serialVersionUID = 2537206344128673963L;

	public AuthenticationSuccessEvent(Authentication authentication) {
		super(authentication);
	}

}
