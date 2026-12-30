/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.csrf;

import java.io.Serial;

import org.springframework.security.access.AccessDeniedException;

/**
 * Thrown when an invalid or missing {@link CsrfToken} is found in the HttpServletRequest.
 *
 * @author Rob Winch
 * @since 3.2
 */
public class CsrfException extends AccessDeniedException {

	@Serial
	private static final long serialVersionUID = 7802567627837252670L;

	public CsrfException(String message) {
		super(message);
	}

}
