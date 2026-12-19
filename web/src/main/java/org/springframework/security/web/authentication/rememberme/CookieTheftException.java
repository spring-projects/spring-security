/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.rememberme;

import java.io.Serial;

/**
 * Thrown if a remember-me cookie is presented that indicates it may have been stolen.
 *
 * @author Luke Taylor
 */
public class CookieTheftException extends RememberMeAuthenticationException {

	@Serial
	private static final long serialVersionUID = -7215039140728554850L;

	public CookieTheftException(String message) {
		super(message);
	}

}
