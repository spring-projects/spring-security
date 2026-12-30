/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.resource.introspection;

import java.io.Serial;

import org.jspecify.annotations.Nullable;

/**
 * Base exception for all OAuth 2.0 Introspection related errors
 *
 * @author Josh Cummings
 * @since 5.2
 */
public class OAuth2IntrospectionException extends RuntimeException {

	@Serial
	private static final long serialVersionUID = -7327790383594166793L;

	public OAuth2IntrospectionException(String message) {
		super(message);
	}

	public OAuth2IntrospectionException(String message, @Nullable Throwable cause) {
		super(message, cause);
	}

}
