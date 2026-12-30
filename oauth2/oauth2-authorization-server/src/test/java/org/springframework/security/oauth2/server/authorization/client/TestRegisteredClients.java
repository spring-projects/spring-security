/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.client;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

/**
 * @author Anoop Garlapati
 */
public final class TestRegisteredClients {

	private TestRegisteredClients() {
	}

	public static RegisteredClient.Builder registeredClient() {
		return RegisteredClient.withId("registration-1")
			.clientId("client-1")
			.clientIdIssuedAt(Instant.now().truncatedTo(ChronoUnit.SECONDS))
			.clientSecret("secret-1")
			.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
			.authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
			.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
			.redirectUri("https://example.com/callback-1")
			.redirectUri("https://example.com/callback-2")
			.redirectUri("https://example.com/callback-3")
			.postLogoutRedirectUri("https://example.com/oidc-post-logout")
			.scope("scope1");
	}

	public static RegisteredClient.Builder registeredClient2() {
		return RegisteredClient.withId("registration-2")
			.clientId("client-2")
			.clientIdIssuedAt(Instant.now().truncatedTo(ChronoUnit.SECONDS))
			.clientSecret("secret-2")
			.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
			.authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
			.authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
			.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
			.clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_POST)
			.redirectUri("https://example.com")
			.postLogoutRedirectUri("https://example.com/oidc-post-logout")
			.scope("scope1")
			.scope("scope2");
	}

	public static RegisteredClient.Builder registeredPublicClient() {
		return RegisteredClient.withId("registration-3")
			.clientId("client-3")
			.clientIdIssuedAt(Instant.now().truncatedTo(ChronoUnit.SECONDS))
			.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
			.clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
			.redirectUri("https://example.com")
			.scope("scope1")
			.clientSettings(ClientSettings.builder().requireProofKey(true).build());
	}

}
