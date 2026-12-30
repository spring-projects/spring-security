/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.oidc.session;

import java.util.Map;

import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.oidc.user.TestOidcUsers;

/**
 * Sample {@link OidcSessionInformation} instances
 */
public final class TestOidcSessionInformations {

	public static OidcSessionInformation create() {
		return create("sessionId");
	}

	public static OidcSessionInformation create(String sessionId) {
		return create(sessionId, TestOidcUsers.create());
	}

	public static OidcSessionInformation create(String sessionId, OidcUser user) {
		return new OidcSessionInformation(sessionId, Map.of("_csrf", "token"), user);
	}

	private TestOidcSessionInformations() {

	}

}
