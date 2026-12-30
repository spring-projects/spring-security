/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication;

import java.io.Serial;

import org.jspecify.annotations.Nullable;

import org.springframework.security.core.AuthenticationException;

/**
 * Thrown if an authentication request could not be processed due to a system problem.
 * <p>
 * This might be thrown if a backend authentication repository is unavailable, for
 * example.
 *
 * @author Ben Alex
 * @see InternalAuthenticationServiceException
 */
public class AuthenticationServiceException extends AuthenticationException {

	@Serial
	private static final long serialVersionUID = -1591626195291329340L;

	/**
	 * Constructs an <code>AuthenticationServiceException</code> with the specified
	 * message.
	 * @param msg the detail message
	 */
	public AuthenticationServiceException(String msg) {
		super(msg);
	}

	/**
	 * Constructs an <code>AuthenticationServiceException</code> with the specified
	 * message and root cause.
	 * @param msg the detail message
	 * @param cause root cause
	 */
	public AuthenticationServiceException(@Nullable String msg, Throwable cause) {
		super(msg, cause);
	}

}
