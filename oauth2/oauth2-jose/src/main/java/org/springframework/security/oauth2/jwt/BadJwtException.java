/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.jwt;

import java.io.Serial;

/**
 * An exception similar to
 * {@link org.springframework.security.authentication.BadCredentialsException} that
 * indicates a {@link Jwt} that is invalid in some way.
 *
 * @author Josh Cummings
 * @since 5.3
 */
public class BadJwtException extends JwtException {

	@Serial
	private static final long serialVersionUID = 7748429527132280501L;

	public BadJwtException(String message) {
		super(message);
	}

	public BadJwtException(String message, Throwable cause) {
		super(message, cause);
	}

}
