/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication;

import java.io.Serial;

import org.springframework.security.core.AuthenticationException;

/**
 * Thrown by {@link ProviderManager} if no {@link AuthenticationProvider} could be found
 * that supports the presented {@link org.springframework.security.core.Authentication}
 * object.
 *
 * @author Ben Alex
 */
public class ProviderNotFoundException extends AuthenticationException {

	@Serial
	private static final long serialVersionUID = 8107665253214447614L;

	/**
	 * Constructs a <code>ProviderNotFoundException</code> with the specified message.
	 * @param msg the detail message
	 */
	public ProviderNotFoundException(String msg) {
		super(msg);
	}

}
