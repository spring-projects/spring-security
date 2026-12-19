/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.converter;

import java.time.Instant;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationResponseType;
import org.springframework.security.oauth2.server.authorization.OAuth2ClientRegistration;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.util.CollectionUtils;

/**
 * A {@link Converter} that converts the provided {@link RegisteredClient} to an
 * {@link OAuth2ClientRegistration}.
 *
 * @author Joe Grandja
 * @since 7.0
 */
public final class RegisteredClientOAuth2ClientRegistrationConverter
		implements Converter<RegisteredClient, OAuth2ClientRegistration> {

	@Override
	public OAuth2ClientRegistration convert(RegisteredClient registeredClient) {
		// @formatter:off
		OAuth2ClientRegistration.Builder builder = OAuth2ClientRegistration.builder()
				.clientId(registeredClient.getClientId())
				.clientName(registeredClient.getClientName());
		Instant clientIdIssuedAt = registeredClient.getClientIdIssuedAt();
		if (clientIdIssuedAt != null) {
			builder.clientIdIssuedAt(clientIdIssuedAt);
		}

		builder
				.tokenEndpointAuthenticationMethod(registeredClient.getClientAuthenticationMethods().iterator().next().getValue());

		if (registeredClient.getClientSecret() != null) {
			builder.clientSecret(registeredClient.getClientSecret());
		}

		if (registeredClient.getClientSecretExpiresAt() != null) {
			builder.clientSecretExpiresAt(registeredClient.getClientSecretExpiresAt());
		}

		if (!CollectionUtils.isEmpty(registeredClient.getRedirectUris())) {
			builder.redirectUris((redirectUris) ->
					redirectUris.addAll(registeredClient.getRedirectUris()));
		}

		builder.grantTypes((grantTypes) ->
				registeredClient.getAuthorizationGrantTypes().forEach((authorizationGrantType) ->
						grantTypes.add(authorizationGrantType.getValue())));

		if (registeredClient.getAuthorizationGrantTypes().contains(AuthorizationGrantType.AUTHORIZATION_CODE)) {
			builder.responseType(OAuth2AuthorizationResponseType.CODE.getValue());
		}

		if (!CollectionUtils.isEmpty(registeredClient.getScopes())) {
			builder.scopes((scopes) ->
					scopes.addAll(registeredClient.getScopes()));
		}

		ClientSettings clientSettings = registeredClient.getClientSettings();

		if (clientSettings.getJwkSetUrl() != null) {
			builder.jwkSetUrl(clientSettings.getJwkSetUrl());
		}

		return builder.build();
		// @formatter:on
	}

}
