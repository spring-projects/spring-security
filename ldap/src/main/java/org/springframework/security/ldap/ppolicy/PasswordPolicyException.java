/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.ldap.ppolicy;

import java.io.Serial;

/**
 * Generic exception raised by the ppolicy package.
 * <p>
 * The <tt>status</tt> property should be checked for more detail on the cause of the
 * exception.
 *
 * @author Luke Taylor
 * @since 3.0
 */
public class PasswordPolicyException extends RuntimeException {

	@Serial
	private static final long serialVersionUID = 2586535034047453106L;

	private final PasswordPolicyErrorStatus status;

	public PasswordPolicyException(PasswordPolicyErrorStatus status) {
		super(status.getDefaultMessage());
		this.status = status;
	}

	public PasswordPolicyErrorStatus getStatus() {
		return this.status;
	}

}
