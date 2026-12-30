/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication;

import java.io.Serial;

/**
 * Thrown if an authentication request is rejected because the account's credentials have
 * expired. Makes no assertion as to whether or not the credentials were valid.
 *
 * @author Ben Alex
 */
public class CredentialsExpiredException extends AccountStatusException {

	@Serial
	private static final long serialVersionUID = -3306615738048904753L;

	/**
	 * Constructs a <code>CredentialsExpiredException</code> with the specified message.
	 * @param msg the detail message
	 */
	public CredentialsExpiredException(String msg) {
		super(msg);
	}

	/**
	 * Constructs a <code>CredentialsExpiredException</code> with the specified message
	 * and root cause.
	 * @param msg the detail message
	 * @param cause root cause
	 */
	public CredentialsExpiredException(String msg, Throwable cause) {
		super(msg, cause);
	}

}
