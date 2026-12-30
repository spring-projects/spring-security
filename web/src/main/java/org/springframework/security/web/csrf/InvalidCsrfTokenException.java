/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.csrf;

import java.io.Serial;

import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;

/**
 * Thrown when an expected {@link CsrfToken} exists, but it does not match the value
 * present on the {@link HttpServletRequest}.
 *
 * @author Rob Winch
 * @since 3.2
 */
public class InvalidCsrfTokenException extends CsrfException {

	@Serial
	private static final long serialVersionUID = -7745955098435417418L;

	/**
	 * Creates a new instance.
	 * @param expectedAccessToken
	 * @param actualAccessToken
	 */
	public InvalidCsrfTokenException(CsrfToken expectedAccessToken, @Nullable String actualAccessToken) {
		super("Invalid CSRF Token '" + actualAccessToken + "' was found on the request parameter '"
				+ expectedAccessToken.getParameterName() + "' or header '" + expectedAccessToken.getHeaderName()
				+ "'.");
	}

}
