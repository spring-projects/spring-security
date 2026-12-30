/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.web.client;

import java.util.Collections;
import java.util.Map;
import java.util.function.Consumer;

import org.jspecify.annotations.Nullable;

import org.springframework.http.HttpRequest;
import org.springframework.http.client.ClientHttpRequest;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.util.Assert;

/**
 * A strategy for resolving a {@link Authentication principal} from an intercepted request
 * using {@link ClientHttpRequest#getAttributes() attributes}.
 *
 * @author Steve Riesenberg
 * @since 6.4
 */
public class RequestAttributePrincipalResolver implements OAuth2ClientHttpRequestInterceptor.PrincipalResolver {

	private static final String PRINCIPAL_ATTR_NAME = RequestAttributePrincipalResolver.class.getName()
		.concat(".principal");

	@Override
	public @Nullable Authentication resolve(HttpRequest request) {
		return (Authentication) request.getAttributes().get(PRINCIPAL_ATTR_NAME);
	}

	/**
	 * Modifies the {@link ClientHttpRequest#getAttributes() attributes} to include the
	 * {@link Authentication principal} to be used to look up the
	 * {@link OAuth2AuthorizedClient}.
	 * @param principal the {@link Authentication principal} to be used to look up the
	 * {@link OAuth2AuthorizedClient}
	 * @return the {@link Consumer} to populate the attributes
	 */
	public static Consumer<Map<String, Object>> principal(Authentication principal) {
		Assert.notNull(principal, "principal cannot be null");
		return (attributes) -> attributes.put(PRINCIPAL_ATTR_NAME, principal);
	}

	/**
	 * Modifies the {@link ClientHttpRequest#getAttributes() attributes} to include the
	 * {@link Authentication principal} to be used to look up the
	 * {@link OAuth2AuthorizedClient}.
	 * @param principalName the {@code principalName} to be used to look up the
	 * {@link OAuth2AuthorizedClient}
	 * @return the {@link Consumer} to populate the attributes
	 */
	public static Consumer<Map<String, Object>> principal(String principalName) {
		Assert.hasText(principalName, "principalName cannot be empty");
		Authentication principal = createAuthentication(principalName);
		return (attributes) -> attributes.put(PRINCIPAL_ATTR_NAME, principal);
	}

	private static Authentication createAuthentication(String principalName) {
		return new AbstractAuthenticationToken(Collections.emptySet()) {
			@Override
			public Object getPrincipal() {
				return principalName;
			}

			@Override
			public @Nullable Object getCredentials() {
				return null;
			}
		};
	}

}
