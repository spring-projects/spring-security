/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core;

import java.io.Serial;
import java.time.Instant;

/**
 * An implementation of an {@link AbstractOAuth2Token} representing a user code as part of
 * the OAuth 2.0 Device Authorization Grant.
 *
 * @author Steve Riesenberg
 * @since 6.1
 * @see OAuth2DeviceCode
 * @see <a target="_blank" href= "https://tools.ietf.org/html/rfc8628#section-3.2">Section
 * 3.2 Device Authorization Response</a>
 */
public class OAuth2UserCode extends AbstractOAuth2Token {

	@Serial
	private static final long serialVersionUID = -3948612521903348476L;

	/**
	 * Constructs an {@code OAuth2UserCode} using the provided parameters.
	 * @param tokenValue the token value
	 * @param issuedAt the time at which the token was issued
	 * @param expiresAt the time at which the token expires
	 */
	public OAuth2UserCode(String tokenValue, Instant issuedAt, Instant expiresAt) {
		super(tokenValue, issuedAt, expiresAt);
	}

}
