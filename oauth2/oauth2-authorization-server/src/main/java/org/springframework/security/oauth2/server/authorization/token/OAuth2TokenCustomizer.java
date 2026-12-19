/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.token;

/**
 * Implementations of this interface are responsible for customizing the OAuth 2.0 Token
 * attributes contained within the {@link OAuth2TokenContext}.
 *
 * @param <T> the type of the context containing the OAuth 2.0 Token attributes
 * @author Joe Grandja
 * @since 7.0
 * @see OAuth2TokenContext
 */
@FunctionalInterface
public interface OAuth2TokenCustomizer<T extends OAuth2TokenContext> {

	/**
	 * Customize the OAuth 2.0 Token attributes.
	 * @param context the context containing the OAuth 2.0 Token attributes
	 */
	void customize(T context);

}
