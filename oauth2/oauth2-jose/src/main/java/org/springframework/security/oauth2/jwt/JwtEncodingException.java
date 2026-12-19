/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.jwt;

import java.io.Serial;

/**
 * This exception is thrown when an error occurs while attempting to encode a JSON Web
 * Token (JWT).
 *
 * @author Joe Grandja
 * @since 5.6
 */
public class JwtEncodingException extends JwtException {

	@Serial
	private static final long serialVersionUID = 6581840872589902213L;

	/**
	 * Constructs a {@code JwtEncodingException} using the provided parameters.
	 * @param message the detail message
	 */
	public JwtEncodingException(String message) {
		super(message);
	}

	/**
	 * Constructs a {@code JwtEncodingException} using the provided parameters.
	 * @param message the detail message
	 * @param cause the root cause
	 */
	public JwtEncodingException(String message, Throwable cause) {
		super(message, cause);
	}

}
