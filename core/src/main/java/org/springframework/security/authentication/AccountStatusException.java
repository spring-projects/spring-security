/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication;

import org.springframework.security.core.AuthenticationException;

/**
 * Base class for authentication exceptions which are caused by a particular user account
 * status (locked, disabled etc).
 *
 * @author Luke Taylor
 */
public abstract class AccountStatusException extends AuthenticationException {

	public AccountStatusException(String msg) {
		super(msg);
	}

	public AccountStatusException(String msg, Throwable cause) {
		super(msg, cause);
	}

}
