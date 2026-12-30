/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.context;

import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;

/**
 * A context that holds information of the Authorization Server runtime environment.
 *
 * @author Joe Grandja
 * @since 7.0
 * @see AuthorizationServerSettings
 * @see AuthorizationServerContextHolder
 */
public interface AuthorizationServerContext {

	/**
	 * Returns {@link AuthorizationServerSettings#getIssuer()} if available, otherwise,
	 * resolves the issuer identifier from the <i>"current"</i> request.
	 *
	 * <p>
	 * The issuer identifier may contain a path component to support
	 * {@link AuthorizationServerSettings#isMultipleIssuersAllowed() multiple issuers per
	 * host} in a multi-tenant hosting configuration.
	 *
	 * <p>
	 * For example:
	 * <ul>
	 * <li>{@code https://example.com/issuer1/oauth2/token} &mdash; resolves the issuer to
	 * {@code https://example.com/issuer1}</li>
	 * <li>{@code https://example.com/issuer2/oauth2/token} &mdash; resolves the issuer to
	 * {@code https://example.com/issuer2}</li>
	 * <li>{@code https://example.com/authz/issuer1/oauth2/token} &mdash; resolves the
	 * issuer to {@code https://example.com/authz/issuer1}</li>
	 * <li>{@code https://example.com/authz/issuer2/oauth2/token} &mdash; resolves the
	 * issuer to {@code https://example.com/authz/issuer2}</li>
	 * </ul>
	 * @return {@link AuthorizationServerSettings#getIssuer()} if available, otherwise,
	 * resolves the issuer identifier from the <i>"current"</i> request
	 */
	String getIssuer();

	/**
	 * Returns the {@link AuthorizationServerSettings}.
	 * @return the {@link AuthorizationServerSettings}
	 */
	AuthorizationServerSettings getAuthorizationServerSettings();

}
