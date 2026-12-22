/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.authentication.rememberme;

import java.io.Serial;

import org.springframework.security.core.AuthenticationException;

/**
 * This exception is thrown when an
 * {@link org.springframework.security.core.Authentication} exception occurs while using
 * the remember-me authentication.
 *
 * @author Luke Taylor
 */
public class RememberMeAuthenticationException extends AuthenticationException {

	@Serial
	private static final long serialVersionUID = 7028526952590057426L;

	/**
	 * Constructs a {@code RememberMeAuthenticationException} with the specified message
	 * and root cause.
	 * @param msg the detail message
	 * @param cause the root cause
	 */
	public RememberMeAuthenticationException(String msg, Throwable cause) {
		super(msg, cause);
	}

	/**
	 * Constructs an {@code RememberMeAuthenticationException} with the specified message
	 * and no root cause.
	 * @param msg the detail message
	 */
	public RememberMeAuthenticationException(String msg) {
		super(msg);
	}

}
