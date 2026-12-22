/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.authentication.ott;

import java.io.Serial;

import org.springframework.security.core.AuthenticationException;

/**
 * An {@link AuthenticationException} that indicates an invalid one-time token.
 *
 * @author Marcus da Coregio
 * @since 6.4
 */
public class InvalidOneTimeTokenException extends AuthenticationException {

	@Serial
	private static final long serialVersionUID = -3651018515682919943L;

	public InvalidOneTimeTokenException(String msg) {
		super(msg);
	}

}
