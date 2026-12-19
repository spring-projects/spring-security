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
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.util.Assert;

/**
 * An {@link Authentication} implementation used for OpenID Connect 1.0 UserInfo Endpoint.
 *
 * @author Steve Riesenberg
 * @since 7.0
 * @see AbstractAuthenticationToken
 * @see OidcUserInfo
 * @see OidcUserInfoAuthenticationProvider
 */
public class OidcUserInfoAuthenticationToken extends AbstractAuthenticationToken {

	@Serial
	private static final long serialVersionUID = -3463488286180103730L;

	private final Authentication principal;

	private final @Nullable OidcUserInfo userInfo;

	/**
	 * Constructs an {@code OidcUserInfoAuthenticationToken} using the provided
	 * parameters.
	 * @param principal the principal
	 */
	public OidcUserInfoAuthenticationToken(Authentication principal) {
		super(Collections.emptyList());
		Assert.notNull(principal, "principal cannot be null");
		this.principal = principal;
		this.userInfo = null;
		setAuthenticated(false);
	}

	/**
	 * Constructs an {@code OidcUserInfoAuthenticationToken} using the provided
	 * parameters.
	 * @param principal the authenticated principal
	 * @param userInfo the UserInfo claims
	 */
	public OidcUserInfoAuthenticationToken(Authentication principal, OidcUserInfo userInfo) {
		super(Collections.emptyList());
		Assert.notNull(principal, "principal cannot be null");
		Assert.notNull(userInfo, "userInfo cannot be null");
		this.principal = principal;
		this.userInfo = userInfo;
		setAuthenticated(true);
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
	 * Returns the UserInfo claims.
	 * @return the UserInfo claims, or {@code null} if not provided
	 */
	public @Nullable OidcUserInfo getUserInfo() {
		return this.userInfo;
	}

}
