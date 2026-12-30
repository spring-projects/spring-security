/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core;

import java.io.Serial;
import java.time.Instant;

import org.jspecify.annotations.Nullable;

/**
 * An implementation of an {@link AbstractOAuth2Token} representing an OAuth 2.0 Refresh
 * Token.
 *
 * <p>
 * A refresh token is a credential that represents an authorization granted by the
 * resource owner to the client. It is used by the client to obtain a new access token
 * when the current access token becomes invalid or expires, or to obtain additional
 * access tokens with identical or narrower scope.
 *
 * @author Joe Grandja
 * @since 5.1
 * @see OAuth2AccessToken
 * @see <a target="_blank" href="https://tools.ietf.org/html/rfc6749#section-1.5">Section
 * 1.5 Refresh Token</a>
 */
public class OAuth2RefreshToken extends AbstractOAuth2Token {

	@Serial
	private static final long serialVersionUID = -4114856398229602435L;

	/**
	 * Constructs an {@code OAuth2RefreshToken} using the provided parameters.
	 * @param tokenValue the token value
	 * @param issuedAt the time at which the token was issued, may be {@code null}
	 */
	public OAuth2RefreshToken(String tokenValue, @Nullable Instant issuedAt) {
		this(tokenValue, issuedAt, null);
	}

	/**
	 * Constructs an {@code OAuth2RefreshToken} using the provided parameters.
	 * @param tokenValue the token value
	 * @param issuedAt the time at which the token was issued, may be {@code null}
	 * @param expiresAt the time at which the token expires, may be {@code null}
	 * @since 5.5
	 */
	public OAuth2RefreshToken(String tokenValue, @Nullable Instant issuedAt, @Nullable Instant expiresAt) {
		super(tokenValue, issuedAt, expiresAt);
	}

}
