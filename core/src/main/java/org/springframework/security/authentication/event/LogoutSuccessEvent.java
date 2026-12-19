/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.event;

import java.io.Serial;

import org.springframework.security.core.Authentication;

/**
 * Application event which indicates successful logout.
 *
 * @author Onur Kagan Ozcan
 * @since 5.2.0
 */
public class LogoutSuccessEvent extends AbstractAuthenticationEvent {

	@Serial
	private static final long serialVersionUID = 5112491795571632311L;

	public LogoutSuccessEvent(Authentication authentication) {
		super(authentication);
	}

}
