/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.access;

import java.io.Serial;

/**
 * Thrown if an authorization request could not be processed due to a system problem.
 * <p>
 * This might be thrown if an <code>AccessDecisionManager</code> implementation could not
 * locate a required method argument, for example.
 *
 * @author Ben Alex
 */
public class AuthorizationServiceException extends AccessDeniedException {

	@Serial
	private static final long serialVersionUID = 4817857292041606900L;

	/**
	 * Constructs an <code>AuthorizationServiceException</code> with the specified
	 * message.
	 * @param msg the detail message
	 */
	public AuthorizationServiceException(String msg) {
		super(msg);
	}

	/**
	 * Constructs an <code>AuthorizationServiceException</code> with the specified message
	 * and root cause.
	 * @param msg the detail message
	 * @param cause root cause
	 */
	public AuthorizationServiceException(String msg, Throwable cause) {
		super(msg, cause);
	}

}
