/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.oidc.authentication;

import java.time.Instant;

import org.junit.jupiter.api.Test;

import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link OidcLogoutAuthenticationToken}.
 *
 * @author Joe Grandja
 */
public class OidcLogoutAuthenticationTokenTests {

	private final String idTokenHint = "id-token";

	private final OidcIdToken idToken = OidcIdToken.withTokenValue(this.idTokenHint)
		.issuer("https://provider.com")
		.subject("principal")
		.issuedAt(Instant.now().minusSeconds(60))
		.expiresAt(Instant.now().plusSeconds(60))
		.build();

	private final TestingAuthenticationToken principal = new TestingAuthenticationToken("principal", "credentials");

	private final String sessionId = "session-1";

	private final String clientId = "client-1";

	private final String postLogoutRedirectUri = "https://example.com/oidc-post-logout";

	private final String state = "state-1";

	@Test
	public void constructorWhenIdTokenHintEmptyThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new OidcLogoutAuthenticationToken("", this.principal, this.sessionId, this.clientId,
					this.postLogoutRedirectUri, this.state))
			.withMessage("idTokenHint cannot be empty");
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new OidcLogoutAuthenticationToken((String) null, this.principal, this.sessionId,
					this.clientId, this.postLogoutRedirectUri, this.state))
			.withMessage("idTokenHint cannot be empty");
	}

	@Test
	public void constructorWhenIdTokenNullThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new OidcLogoutAuthenticationToken((OidcIdToken) null, this.principal, this.sessionId,
					this.clientId, this.postLogoutRedirectUri, this.state))
			.withMessage("idToken cannot be null");
	}

	@Test
	public void constructorWhenPrincipalNullThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new OidcLogoutAuthenticationToken(this.idTokenHint, null, this.sessionId, this.clientId,
					this.postLogoutRedirectUri, this.state))
			.withMessage("principal cannot be null");
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new OidcLogoutAuthenticationToken(this.idToken, null, this.sessionId, this.clientId,
					this.postLogoutRedirectUri, this.state))
			.withMessage("principal cannot be null");
	}

	@Test
	public void constructorWhenIdTokenHintProvidedThenCreated() {
		OidcLogoutAuthenticationToken authentication = new OidcLogoutAuthenticationToken(this.idTokenHint,
				this.principal, this.sessionId, this.clientId, this.postLogoutRedirectUri, this.state);
		assertThat(authentication.getPrincipal()).isEqualTo(this.principal);
		assertThat(authentication.getCredentials().toString()).isEmpty();
		assertThat(authentication.getIdTokenHint()).isEqualTo(this.idTokenHint);
		assertThat(authentication.getIdToken()).isNull();
		assertThat(authentication.getSessionId()).isEqualTo(this.sessionId);
		assertThat(authentication.getClientId()).isEqualTo(this.clientId);
		assertThat(authentication.getPostLogoutRedirectUri()).isEqualTo(this.postLogoutRedirectUri);
		assertThat(authentication.getState()).isEqualTo(this.state);
		assertThat(authentication.isAuthenticated()).isFalse();
	}

	@Test
	public void constructorWhenIdTokenProvidedThenCreated() {
		OidcLogoutAuthenticationToken authentication = new OidcLogoutAuthenticationToken(this.idToken, this.principal,
				this.sessionId, this.clientId, this.postLogoutRedirectUri, this.state);
		assertThat(authentication.getPrincipal()).isEqualTo(this.principal);
		assertThat(authentication.getCredentials().toString()).isEmpty();
		assertThat(authentication.getIdTokenHint()).isEqualTo(this.idToken.getTokenValue());
		assertThat(authentication.getIdToken()).isEqualTo(this.idToken);
		assertThat(authentication.getSessionId()).isEqualTo(this.sessionId);
		assertThat(authentication.getClientId()).isEqualTo(this.clientId);
		assertThat(authentication.getPostLogoutRedirectUri()).isEqualTo(this.postLogoutRedirectUri);
		assertThat(authentication.getState()).isEqualTo(this.state);
		assertThat(authentication.isAuthenticated()).isTrue();
	}

}
