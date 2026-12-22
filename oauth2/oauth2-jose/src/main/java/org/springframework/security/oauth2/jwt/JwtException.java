/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.jwt;

import java.io.Serial;

/**
 * Base exception for all JSON Web Token (JWT) related errors.
 *
 * @author Joe Grandja
 * @since 5.0
 */
public class JwtException extends RuntimeException {

	@Serial
	private static final long serialVersionUID = -3070197880233583797L;

	/**
	 * Constructs a {@code JwtException} using the provided parameters.
	 * @param message the detail message
	 */
	public JwtException(String message) {
		super(message);
	}

	/**
	 * Constructs a {@code JwtException} using the provided parameters.
	 * @param message the detail message
	 * @param cause the root cause
	 */
	public JwtException(String message, Throwable cause) {
		super(message, cause);
	}

}
