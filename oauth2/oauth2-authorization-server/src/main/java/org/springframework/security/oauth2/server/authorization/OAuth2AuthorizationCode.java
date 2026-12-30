/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization;

import java.io.Serial;
import java.time.Instant;

import org.springframework.security.oauth2.core.AbstractOAuth2Token;

/**
 * An implementation of an {@link AbstractOAuth2Token} representing an OAuth 2.0
 * Authorization Code Grant.
 *
 * @author Joe Grandja
 * @since 7.0
 * @see AbstractOAuth2Token
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc6749#section-4.1">Section
 * 4.1 Authorization Code Grant</a>
 */
public class OAuth2AuthorizationCode extends AbstractOAuth2Token {

	@Serial
	private static final long serialVersionUID = 3789328028057414501L;

	/**
	 * Constructs an {@code OAuth2AuthorizationCode} using the provided parameters.
	 * @param tokenValue the token value
	 * @param issuedAt the time at which the token was issued
	 * @param expiresAt the time at which the token expires
	 */
	public OAuth2AuthorizationCode(String tokenValue, Instant issuedAt, Instant expiresAt) {
		super(tokenValue, issuedAt, expiresAt);
	}

}
