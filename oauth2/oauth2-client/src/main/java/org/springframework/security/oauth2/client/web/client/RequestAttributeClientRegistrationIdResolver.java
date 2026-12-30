/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.web.client;

import java.util.Map;
import java.util.function.Consumer;

import org.jspecify.annotations.Nullable;

import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpRequest;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.web.ClientAttributes;

/**
 * A strategy for resolving a {@code clientRegistrationId} from an intercepted request
 * using {@link ClientHttpRequest#getAttributes() attributes}.
 *
 * @author Steve Riesenberg
 * @since 6.4
 * @see OAuth2ClientHttpRequestInterceptor
 */
public final class RequestAttributeClientRegistrationIdResolver
		implements OAuth2ClientHttpRequestInterceptor.ClientRegistrationIdResolver {

	@Override
	public @Nullable String resolve(HttpRequest request) {
		return ClientAttributes.resolveClientRegistrationId(request.getAttributes());
	}

	/**
	 * Modifies the {@link ClientHttpRequest#getAttributes() attributes} to include the
	 * {@link ClientRegistration#getRegistrationId() clientRegistrationId} to be used to
	 * look up the {@link OAuth2AuthorizedClient}.
	 * @param clientRegistrationId the {@link ClientRegistration#getRegistrationId()
	 * clientRegistrationId} to be used to look up the {@link OAuth2AuthorizedClient}
	 * @return the {@link Consumer} to populate the attributes
	 */
	public static Consumer<Map<String, Object>> clientRegistrationId(String clientRegistrationId) {
		return ClientAttributes.clientRegistrationId(clientRegistrationId);
	}

}
