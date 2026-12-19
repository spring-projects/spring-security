/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.rememberme;

import java.io.Serial;

/**
 * Exception thrown by a RememberMeServices implementation to indicate that a submitted
 * cookie is of an invalid format or has expired.
 *
 * @author Luke Taylor
 */
public class InvalidCookieException extends RememberMeAuthenticationException {

	@Serial
	private static final long serialVersionUID = -7952247791921087125L;

	public InvalidCookieException(String message) {
		super(message);
	}

}
