/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.oidc.userinfo;

import org.jspecify.annotations.Nullable;

import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.util.Assert;

/**
 * The source for the converter to
 * {@link org.springframework.security.oauth2.core.oidc.user.OidcUser}.
 *
 * @author Rob Winch
 * @since 7.0
 */
public class OidcUserSource {

	private final OidcUserRequest userRequest;

	private final @Nullable OidcUserInfo userInfo;

	private final @Nullable OAuth2User oauth2User;

	public OidcUserSource(OidcUserRequest userRequest) {
		this(userRequest, null, null);
	}

	public OidcUserSource(OidcUserRequest userRequest, @Nullable OidcUserInfo userInfo,
			@Nullable OAuth2User oauth2User) {
		Assert.notNull(userRequest, "userRequest cannot be null");
		this.userRequest = userRequest;
		this.userInfo = userInfo;
		this.oauth2User = oauth2User;
	}

	public OidcUserRequest getUserRequest() {
		return this.userRequest;
	}

	public @Nullable OidcUserInfo getUserInfo() {
		return this.userInfo;
	}

	public @Nullable OAuth2User getOauth2User() {
		return this.oauth2User;
	}

}
