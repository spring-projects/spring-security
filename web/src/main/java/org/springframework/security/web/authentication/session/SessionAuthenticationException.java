/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.session;

import java.io.Serial;

import org.springframework.security.core.AuthenticationException;

/**
 * Thrown by an {@link SessionAuthenticationStrategy} or
 * {@link SessionAuthenticationStrategy} to indicate that an authentication object is not
 * valid for the current session, typically because the same user has exceeded the number
 * of sessions they are allowed to have concurrently.
 *
 * @author Luke Taylor
 * @since 3.0
 * @see SessionAuthenticationStrategy
 */
public class SessionAuthenticationException extends AuthenticationException {

	@Serial
	private static final long serialVersionUID = -2359914603911936474L;

	public SessionAuthenticationException(String msg) {
		super(msg);
	}

}
