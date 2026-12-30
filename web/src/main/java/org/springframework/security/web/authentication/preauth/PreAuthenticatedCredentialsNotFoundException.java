/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.preauth;

import java.io.Serial;

import org.springframework.security.core.AuthenticationException;

public class PreAuthenticatedCredentialsNotFoundException extends AuthenticationException {

	@Serial
	private static final long serialVersionUID = 2026209817833032728L;

	public PreAuthenticatedCredentialsNotFoundException(String msg) {
		super(msg);
	}

	/**
	 * Creates a new instance with the given message and cause.
	 * @param message The message for the Exception
	 * @param cause The Exception that caused this Exception.
	 */
	public PreAuthenticatedCredentialsNotFoundException(String message, Throwable cause) {
		super(message, cause);
	}

}
