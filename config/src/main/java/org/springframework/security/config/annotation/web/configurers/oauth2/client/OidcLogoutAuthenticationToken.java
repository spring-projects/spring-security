/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web.configurers.oauth2.client;

import java.io.Serial;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.oauth2.client.registration.ClientRegistration;

/**
 * An {@link org.springframework.security.core.Authentication} instance that represents a
 * request to authenticate an OIDC Logout Token.
 *
 * @author Josh Cummings
 * @since 6.2
 */
class OidcLogoutAuthenticationToken extends AbstractAuthenticationToken {

	@Serial
	private static final long serialVersionUID = -1568528983223505540L;

	private final String logoutToken;

	private final ClientRegistration clientRegistration;

	/**
	 * Construct an {@link OidcLogoutAuthenticationToken}.
	 * @param logoutToken a signed, serialized OIDC Logout token
	 * @param clientRegistration the {@link ClientRegistration client} associated with
	 * this token; this is usually derived from material in the logout HTTP request
	 */
	OidcLogoutAuthenticationToken(String logoutToken, ClientRegistration clientRegistration) {
		super(AuthorityUtils.NO_AUTHORITIES);
		this.logoutToken = logoutToken;
		this.clientRegistration = clientRegistration;
	}

	/**
	 * {@inheritDoc}
	 */
	@Override
	public String getCredentials() {
		return this.logoutToken;
	}

	/**
	 * {@inheritDoc}
	 */
	@Override
	public String getPrincipal() {
		return this.logoutToken;
	}

	/**
	 * Get the signed, serialized OIDC Logout token.
	 * @return the logout token
	 */
	String getLogoutToken() {
		return this.logoutToken;
	}

	/**
	 * Get the {@link ClientRegistration} associated with this logout token.
	 * @return the {@link ClientRegistration}
	 */
	ClientRegistration getClientRegistration() {
		return this.clientRegistration;
	}

}
