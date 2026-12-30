/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication;

import java.io.Serial;

/**
 * Thrown if an authentication request is rejected because the account has expired. Makes
 * no assertion as to whether or not the credentials were valid.
 *
 * @author Ben Alex
 */
public class AccountExpiredException extends AccountStatusException {

	@Serial
	private static final long serialVersionUID = 3732869526329993353L;

	/**
	 * Constructs a <code>AccountExpiredException</code> with the specified message.
	 * @param msg the detail message
	 */
	public AccountExpiredException(String msg) {
		super(msg);
	}

	/**
	 * Constructs a <code>AccountExpiredException</code> with the specified message and
	 * root cause.
	 * @param msg the detail message
	 * @param cause root cause
	 */
	public AccountExpiredException(String msg, Throwable cause) {
		super(msg, cause);
	}

}
