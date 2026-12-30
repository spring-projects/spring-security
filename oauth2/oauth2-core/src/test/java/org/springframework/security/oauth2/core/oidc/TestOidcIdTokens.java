/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.core.oidc;

import java.time.Instant;
import java.util.List;

/**
 * Test {@link OidcIdToken}s
 *
 * @author Josh Cummings
 */
public final class TestOidcIdTokens {

	private TestOidcIdTokens() {
	}

	public static OidcIdToken.Builder idToken() {
		// @formatter:off
		return OidcIdToken.withTokenValue("id-token")
				.issuer("https://example.com")
				.audience(List.of("client-id"))
				.subject("subject")
				.issuedAt(Instant.now())
				.expiresAt(Instant.now()
				.plusSeconds(86400))
				.claim("id", "id");
		// @formatter:on
	}

}
