/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.password;

import java.io.Serial;

import org.springframework.security.core.AuthenticationException;

/**
 * Indicates that the provided password is compromised.
 *
 * @author Marcus da Coregio
 * @since 6.3
 */
public class CompromisedPasswordException extends AuthenticationException {

	@Serial
	private static final long serialVersionUID = -885858958297842864L;

	public CompromisedPasswordException(String message) {
		super(message);
	}

	public CompromisedPasswordException(String message, Throwable cause) {
		super(message, cause);
	}

}
