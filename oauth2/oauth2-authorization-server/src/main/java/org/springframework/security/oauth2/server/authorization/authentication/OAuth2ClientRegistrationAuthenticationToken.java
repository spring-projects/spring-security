/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.authentication;

import java.io.Serial;
import java.util.Collections;

import org.jspecify.annotations.Nullable;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.OAuth2ClientRegistration;
import org.springframework.util.Assert;

/**
 * An {@link Authentication} implementation used for the OAuth 2.0 Dynamic Client
 * Registration Endpoint.
 *
 * @author Joe Grandja
 * @since 7.0
 * @see AbstractAuthenticationToken
 * @see OAuth2ClientRegistration
 * @see OAuth2ClientRegistrationAuthenticationProvider
 */
public class OAuth2ClientRegistrationAuthenticationToken extends AbstractAuthenticationToken {

	@Serial
	private static final long serialVersionUID = 7135429161909989115L;

	private final @Nullable Authentication principal;

	private final OAuth2ClientRegistration clientRegistration;

	/**
	 * Constructs an {@code OAuth2ClientRegistrationAuthenticationToken} using the
	 * provided parameters.
	 * @param principal the authenticated principal
	 * @param clientRegistration the client registration
	 */
	public OAuth2ClientRegistrationAuthenticationToken(@Nullable Authentication principal,
			OAuth2ClientRegistration clientRegistration) {
		super(Collections.emptyList());
		Assert.notNull(clientRegistration, "clientRegistration cannot be null");
		this.principal = principal;
		this.clientRegistration = clientRegistration;
		if (principal != null) {
			setAuthenticated(principal.isAuthenticated());
		}
	}

	@Override
	public @Nullable Object getPrincipal() {
		return this.principal;
	}

	@Override
	public Object getCredentials() {
		return "";
	}

	/**
	 * Returns the client registration.
	 * @return the client registration
	 */
	public OAuth2ClientRegistration getClientRegistration() {
		return this.clientRegistration;
	}

}
