/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core;

import java.io.Serializable;

import org.jspecify.annotations.Nullable;

import org.springframework.util.Assert;

/**
 * A representation of an OAuth 2.0 Error.
 *
 * <p>
 * At a minimum, an error response will contain an error code. The error code may be one
 * of the standard codes defined by the specification, or a new code defined in the OAuth
 * Extensions Error Registry, for cases where protocol extensions require additional error
 * code(s) above the standard codes.
 *
 * @author Joe Grandja
 * @since 5.0
 * @see OAuth2ErrorCodes
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc6749#section-11.4">Section
 * 11.4 OAuth Extensions Error Registry</a>
 */
public class OAuth2Error implements Serializable {

	private static final long serialVersionUID = 620L;

	private final String errorCode;

	private final @Nullable String description;

	private final @Nullable String uri;

	/**
	 * Constructs an {@code OAuth2Error} using the provided parameters.
	 * @param errorCode the error code
	 */
	public OAuth2Error(String errorCode) {
		this(errorCode, null, null);
	}

	/**
	 * Constructs an {@code OAuth2Error} using the provided parameters.
	 * @param errorCode the error code
	 * @param description the error description, may be {@code null}
	 * @param uri the error uri, may be {@code null}
	 */
	public OAuth2Error(String errorCode, @Nullable String description, @Nullable String uri) {
		Assert.hasText(errorCode, "errorCode cannot be empty");
		this.errorCode = errorCode;
		this.description = description;
		this.uri = uri;
	}

	/**
	 * Returns the error code.
	 * @return the error code
	 */
	public final String getErrorCode() {
		return this.errorCode;
	}

	/**
	 * Returns the error description.
	 * @return the error description, or {@code null} if not available
	 */
	public final @Nullable String getDescription() {
		return this.description;
	}

	/**
	 * Returns the error uri.
	 * @return the error uri, or {@code null} if not available
	 */
	public final @Nullable String getUri() {
		return this.uri;
	}

	@Override
	public String toString() {
		return "[" + this.getErrorCode() + "] " + ((this.getDescription() != null) ? this.getDescription() : "");
	}

}
