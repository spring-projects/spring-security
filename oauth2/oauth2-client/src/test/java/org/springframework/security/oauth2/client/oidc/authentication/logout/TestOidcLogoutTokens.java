/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.oidc.authentication.logout;

import java.time.Instant;
import java.util.Collections;

import org.springframework.security.oauth2.core.oidc.user.OidcUser;

public final class TestOidcLogoutTokens {

	public static OidcLogoutToken.Builder withUser(OidcUser user) {
		OidcLogoutToken.Builder builder = OidcLogoutToken.withTokenValue("token")
			.audience(Collections.singleton("client-id"))
			.issuedAt(Instant.now())
			.issuer(user.getIssuer().toString())
			.jti("id")
			.subject(user.getSubject());
		if (user.hasClaim(LogoutTokenClaimNames.SID)) {
			builder.sessionId(user.getClaimAsString(LogoutTokenClaimNames.SID));
		}
		return builder;
	}

	public static OidcLogoutToken.Builder withSessionId(String issuer, String sessionId) {
		return OidcLogoutToken.withTokenValue("token")
			.audience(Collections.singleton("client-id"))
			.issuedAt(Instant.now())
			.issuer(issuer)
			.jti("id")
			.sessionId(sessionId);
	}

	public static OidcLogoutToken.Builder withSubject(String issuer, String subject) {
		return OidcLogoutToken.withTokenValue("token")
			.audience(Collections.singleton("client-id"))
			.issuedAt(Instant.now())
			.issuer(issuer)
			.jti("id")
			.subject(subject);
	}

	private TestOidcLogoutTokens() {

	}

}
