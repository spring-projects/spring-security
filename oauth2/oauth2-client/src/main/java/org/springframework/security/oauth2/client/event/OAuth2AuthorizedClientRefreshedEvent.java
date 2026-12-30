/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.event;

import java.io.Serial;

import org.springframework.context.ApplicationEvent;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.core.endpoint.OAuth2AccessTokenResponse;
import org.springframework.util.Assert;

/**
 * An event that is published when an {@link OAuth2AuthorizedClient} is refreshed as a
 * result of using a {@code refresh_token} to obtain an OAuth 2.0 Access Token Response.
 *
 * @author Steve Riesenberg
 * @since 6.5
 */
public final class OAuth2AuthorizedClientRefreshedEvent extends ApplicationEvent {

	@Serial
	private static final long serialVersionUID = -2178028089321556476L;

	private final OAuth2AuthorizedClient authorizedClient;

	/**
	 * Creates a new instance with the provided parameters.
	 * @param accessTokenResponse the {@link OAuth2AccessTokenResponse} that triggered the
	 * event
	 * @param authorizedClient the refreshed {@link OAuth2AuthorizedClient}
	 */
	public OAuth2AuthorizedClientRefreshedEvent(OAuth2AccessTokenResponse accessTokenResponse,
			OAuth2AuthorizedClient authorizedClient) {
		super(accessTokenResponse);
		Assert.notNull(authorizedClient, "authorizedClient cannot be null");
		this.authorizedClient = authorizedClient;
	}

	/**
	 * Returns the {@link OAuth2AccessTokenResponse} that triggered the event.
	 * @return the access token response
	 */
	public OAuth2AccessTokenResponse getAccessTokenResponse() {
		return (OAuth2AccessTokenResponse) this.getSource();
	}

	/**
	 * Returns the refreshed {@link OAuth2AuthorizedClient}.
	 * @return the authorized client
	 */
	public OAuth2AuthorizedClient getAuthorizedClient() {
		return this.authorizedClient;
	}

}
