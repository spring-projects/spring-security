/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.authentication;

import java.io.Serial;
import java.util.Map;
import java.util.Set;

import org.jspecify.annotations.Nullable;

import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.util.Assert;

/**
 * An {@link Authentication} implementation for the OAuth 2.0 Authorization Request used
 * in the Authorization Code Grant.
 *
 * @author Joe Grandja
 * @since 7.0
 * @see OAuth2AuthorizationCodeRequestAuthenticationProvider
 * @see OAuth2AuthorizationConsentAuthenticationProvider
 */
public class OAuth2AuthorizationCodeRequestAuthenticationToken
		extends AbstractOAuth2AuthorizationCodeRequestAuthenticationToken {

	@Serial
	private static final long serialVersionUID = -1946164725241393094L;

	private final @Nullable OAuth2AuthorizationCode authorizationCode;

	private boolean validated;

	/**
	 * Constructs an {@code OAuth2AuthorizationCodeRequestAuthenticationToken} using the
	 * provided parameters.
	 * @param authorizationUri the authorization URI
	 * @param clientId the client identifier
	 * @param principal the {@code Principal} (Resource Owner)
	 * @param redirectUri the redirect uri
	 * @param state the state
	 * @param scopes the requested scope(s)
	 * @param additionalParameters the additional parameters
	 */
	public OAuth2AuthorizationCodeRequestAuthenticationToken(String authorizationUri, String clientId,
			Authentication principal, @Nullable String redirectUri, @Nullable String state,
			@Nullable Set<String> scopes, @Nullable Map<String, Object> additionalParameters) {
		super(authorizationUri, clientId, principal, redirectUri, state, scopes, additionalParameters);
		this.authorizationCode = null;
	}

	/**
	 * Constructs an {@code OAuth2AuthorizationCodeRequestAuthenticationToken} using the
	 * provided parameters.
	 * @param authorizationUri the authorization URI
	 * @param clientId the client identifier
	 * @param principal the {@code Principal} (Resource Owner)
	 * @param authorizationCode the {@link OAuth2AuthorizationCode}
	 * @param redirectUri the redirect uri
	 * @param state the state
	 * @param scopes the authorized scope(s)
	 */
	public OAuth2AuthorizationCodeRequestAuthenticationToken(String authorizationUri, String clientId,
			Authentication principal, OAuth2AuthorizationCode authorizationCode, @Nullable String redirectUri,
			@Nullable String state, @Nullable Set<String> scopes) {
		super(authorizationUri, clientId, principal, redirectUri, state, scopes, null);
		Assert.notNull(authorizationCode, "authorizationCode cannot be null");
		this.authorizationCode = authorizationCode;
		this.validated = true;
		setAuthenticated(true);
	}

	/**
	 * Returns the {@link OAuth2AuthorizationCode}.
	 * @return the {@link OAuth2AuthorizationCode}
	 */
	public @Nullable OAuth2AuthorizationCode getAuthorizationCode() {
		return this.authorizationCode;
	}

	/**
	 * Returns {@code true} if this
	 * {@code OAuth2AuthorizationCodeRequestAuthenticationToken} is validated.
	 * @return {@code true} if this
	 * {@code OAuth2AuthorizationCodeRequestAuthenticationToken} is validated,
	 * {@code false} otherwise
	 * @since 7.2
	 */
	public boolean isValidated() {
		return this.validated;
	}

	/**
	 * Set the provided {@code OAuth2AuthorizationCodeRequestAuthenticationToken} as
	 * validated.
	 * @param validAuthorizationCodeRequestAuthentication the valid
	 * {@code OAuth2AuthorizationCodeRequestAuthenticationToken}
	 * @return the {@code OAuth2AuthorizationCodeRequestAuthenticationToken} as validated
	 * @since 7.2
	 */
	public static OAuth2AuthorizationCodeRequestAuthenticationToken validated(
			OAuth2AuthorizationCodeRequestAuthenticationToken validAuthorizationCodeRequestAuthentication) {
		validAuthorizationCodeRequestAuthentication.validated = true;
		return validAuthorizationCodeRequestAuthentication;
	}

}
