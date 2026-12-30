/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.authentication;

/**
 * The values defined for the "prompt" parameter for the OpenID Connect 1.0 Authentication
 * Request.
 *
 * @author Joe Grandja
 * @since 7.0
 */
final class OidcPrompt {

	static final String NONE = "none";

	static final String LOGIN = "login";

	static final String CONSENT = "consent";

	static final String SELECT_ACCOUNT = "select_account";

	private OidcPrompt() {
	}

}
