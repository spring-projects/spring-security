/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.authentication;

import java.io.Serial;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

import org.jspecify.annotations.Nullable;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2DeviceCode;
import org.springframework.security.oauth2.core.OAuth2UserCode;
import org.springframework.util.Assert;

/**
 * An {@link Authentication} implementation for the Device Authorization Request used in
 * the OAuth 2.0 Device Authorization Grant.
 *
 * @author Steve Riesenberg
 * @since 7.0
 * @see AbstractAuthenticationToken
 * @see OAuth2ClientAuthenticationToken
 * @see OAuth2DeviceAuthorizationRequestAuthenticationProvider
 */
public class OAuth2DeviceAuthorizationRequestAuthenticationToken extends AbstractAuthenticationToken {

	@Serial
	private static final long serialVersionUID = -561059025431630645L;

	private final Authentication clientPrincipal;

	private final @Nullable String authorizationUri;

	private final Set<String> scopes;

	private final @Nullable OAuth2DeviceCode deviceCode;

	private final @Nullable OAuth2UserCode userCode;

	private final Map<String, Object> additionalParameters;

	/**
	 * Constructs an {@code OAuth2DeviceAuthorizationRequestAuthenticationToken} using the
	 * provided parameters.
	 * @param clientPrincipal the authenticated client principal
	 * @param authorizationUri the authorization {@code URI}
	 * @param scopes the requested scope(s)
	 * @param additionalParameters the additional parameters
	 */
	public OAuth2DeviceAuthorizationRequestAuthenticationToken(Authentication clientPrincipal, String authorizationUri,
			@Nullable Set<String> scopes, @Nullable Map<String, Object> additionalParameters) {
		super(Collections.emptyList());
		Assert.notNull(clientPrincipal, "clientPrincipal cannot be null");
		Assert.hasText(authorizationUri, "authorizationUri cannot be empty");
		this.clientPrincipal = clientPrincipal;
		this.authorizationUri = authorizationUri;
		this.scopes = Collections.unmodifiableSet((scopes != null) ? new HashSet<>(scopes) : Collections.emptySet());
		this.additionalParameters = Collections.unmodifiableMap(
				(additionalParameters != null) ? new HashMap<>(additionalParameters) : Collections.emptyMap());
		this.deviceCode = null;
		this.userCode = null;
	}

	/**
	 * Constructs an {@code OAuth2DeviceAuthorizationRequestAuthenticationToken} using the
	 * provided parameters.
	 * @param clientPrincipal the authenticated client principal
	 * @param scopes the requested scope(s)
	 * @param deviceCode the {@link OAuth2DeviceCode}
	 * @param userCode the {@link OAuth2UserCode}
	 */
	public OAuth2DeviceAuthorizationRequestAuthenticationToken(Authentication clientPrincipal,
			@Nullable Set<String> scopes, OAuth2DeviceCode deviceCode, OAuth2UserCode userCode) {
		super(Collections.emptyList());
		Assert.notNull(clientPrincipal, "clientPrincipal cannot be null");
		Assert.notNull(deviceCode, "deviceCode cannot be null");
		Assert.notNull(userCode, "userCode cannot be null");
		this.clientPrincipal = clientPrincipal;
		this.scopes = Collections.unmodifiableSet((scopes != null) ? new HashSet<>(scopes) : Collections.emptySet());
		this.deviceCode = deviceCode;
		this.userCode = userCode;
		this.authorizationUri = null;
		this.additionalParameters = Collections.emptyMap();
		setAuthenticated(true);
	}

	@Override
	public Object getPrincipal() {
		return this.clientPrincipal;
	}

	@Override
	public Object getCredentials() {
		return "";
	}

	/**
	 * Returns the authorization {@code URI}.
	 * @return the authorization {@code URI}
	 */
	public @Nullable String getAuthorizationUri() {
		return this.authorizationUri;
	}

	/**
	 * Returns the requested scope(s).
	 * @return the requested scope(s)
	 */
	public Set<String> getScopes() {
		return this.scopes;
	}

	/**
	 * Returns the device code.
	 * @return the device code
	 */
	public @Nullable OAuth2DeviceCode getDeviceCode() {
		return this.deviceCode;
	}

	/**
	 * Returns the user code.
	 * @return the user code
	 */
	public @Nullable OAuth2UserCode getUserCode() {
		return this.userCode;
	}

	/**
	 * Returns the additional parameters.
	 * @return the additional parameters
	 */
	public Map<String, Object> getAdditionalParameters() {
		return this.additionalParameters;
	}

}
