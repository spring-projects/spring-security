/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.oidc.authentication;

import java.io.Serial;
import java.util.Collections;

import org.jspecify.annotations.Nullable;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.server.authorization.oidc.OidcClientRegistration;
import org.springframework.util.Assert;

/**
 * An {@link Authentication} implementation used for OpenID Connect 1.0 Dynamic Client
 * Registration (and Configuration) Endpoint.
 *
 * @author Joe Grandja
 * @author Ovidiu Popa
 * @since 7.0
 * @see AbstractAuthenticationToken
 * @see OidcClientRegistration
 * @see OidcClientRegistrationAuthenticationProvider
 * @see OidcClientConfigurationAuthenticationProvider
 */
public class OidcClientRegistrationAuthenticationToken extends AbstractAuthenticationToken {

	@Serial
	private static final long serialVersionUID = 5392324479052435784L;

	private final Authentication principal;

	private final @Nullable OidcClientRegistration clientRegistration;

	private final @Nullable String clientId;

	/**
	 * Constructs an {@code OidcClientRegistrationAuthenticationToken} using the provided
	 * parameters.
	 * @param principal the authenticated principal
	 * @param clientRegistration the client registration
	 */
	public OidcClientRegistrationAuthenticationToken(Authentication principal,
			OidcClientRegistration clientRegistration) {
		super(Collections.emptyList());
		Assert.notNull(principal, "principal cannot be null");
		Assert.notNull(clientRegistration, "clientRegistration cannot be null");
		this.principal = principal;
		this.clientRegistration = clientRegistration;
		this.clientId = null;
		setAuthenticated(principal.isAuthenticated());
	}

	/**
	 * Constructs an {@code OidcClientRegistrationAuthenticationToken} using the provided
	 * parameters.
	 * @param principal the authenticated principal
	 * @param clientId the client identifier
	 */
	public OidcClientRegistrationAuthenticationToken(Authentication principal, String clientId) {
		super(Collections.emptyList());
		Assert.notNull(principal, "principal cannot be null");
		Assert.hasText(clientId, "clientId cannot be empty");
		this.principal = principal;
		this.clientRegistration = null;
		this.clientId = clientId;
		setAuthenticated(principal.isAuthenticated());
	}

	@Override
	public Object getPrincipal() {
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
	public @Nullable OidcClientRegistration getClientRegistration() {
		return this.clientRegistration;
	}

	/**
	 * Returns the client identifier.
	 * @return the client identifier
	 */
	public @Nullable String getClientId() {
		return this.clientId;
	}

}
