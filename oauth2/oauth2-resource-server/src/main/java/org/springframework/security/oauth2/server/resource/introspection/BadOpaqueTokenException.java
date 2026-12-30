/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.resource.introspection;

import java.io.Serial;

import org.jspecify.annotations.Nullable;

/**
 * An exception similar to
 * {@link org.springframework.security.authentication.BadCredentialsException} that
 * indicates an opaque token that is invalid in some way.
 *
 * @author Josh Cummings
 * @since 5.3
 */
public class BadOpaqueTokenException extends OAuth2IntrospectionException {

	@Serial
	private static final long serialVersionUID = -6937847463454551076L;

	public BadOpaqueTokenException(String message) {
		super(message);
	}

	public BadOpaqueTokenException(String message, @Nullable Throwable cause) {
		super(message, cause);
	}

}
