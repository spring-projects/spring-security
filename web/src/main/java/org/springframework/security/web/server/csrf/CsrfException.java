/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.server.csrf;

import java.io.Serial;

import org.springframework.security.access.AccessDeniedException;

/**
 * Thrown when an invalid or missing {@link CsrfToken} is found in the ServerWebExchange.
 *
 * @author Rob Winch
 * @since 5.0
 */
public class CsrfException extends AccessDeniedException {

	@Serial
	private static final long serialVersionUID = -8209680716517631141L;

	public CsrfException(String message) {
		super(message);
	}

}
