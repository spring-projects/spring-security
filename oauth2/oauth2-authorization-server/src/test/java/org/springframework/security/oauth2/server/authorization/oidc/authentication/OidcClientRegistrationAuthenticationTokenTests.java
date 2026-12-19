/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.server.authorization.oidc.authentication;

import org.junit.jupiter.api.Test;

import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.oauth2.server.authorization.oidc.OidcClientRegistration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link OidcClientRegistrationAuthenticationToken}.
 *
 * @author Joe Grandja
 */
public class OidcClientRegistrationAuthenticationTokenTests {

	private TestingAuthenticationToken principal = new TestingAuthenticationToken("principal", "credentials");

	private OidcClientRegistration clientRegistration = OidcClientRegistration.builder()
		.redirectUri("https://client.example.com")
		.build();

	@Test
	public void constructorWhenPrincipalNullThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new OidcClientRegistrationAuthenticationToken(null, this.clientRegistration))
			.withMessage("principal cannot be null");
	}

	@Test
	public void constructorWhenClientRegistrationNullThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException()
			.isThrownBy(
					() -> new OidcClientRegistrationAuthenticationToken(this.principal, (OidcClientRegistration) null))
			.withMessage("clientRegistration cannot be null");
	}

	@Test
	public void constructorWhenClientIdNullThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new OidcClientRegistrationAuthenticationToken(this.principal, (String) null))
			.withMessage("clientId cannot be empty");
	}

	@Test
	public void constructorWhenClientIdEmptyThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new OidcClientRegistrationAuthenticationToken(this.principal, ""))
			.withMessage("clientId cannot be empty");
	}

	@Test
	public void constructorWhenOidcClientRegistrationProvidedThenCreated() {
		OidcClientRegistrationAuthenticationToken authentication = new OidcClientRegistrationAuthenticationToken(
				this.principal, this.clientRegistration);

		assertThat(authentication.getPrincipal()).isEqualTo(this.principal);
		assertThat(authentication.getCredentials().toString()).isEmpty();
		assertThat(authentication.getClientRegistration()).isEqualTo(this.clientRegistration);
		assertThat(authentication.getClientId()).isNull();
		assertThat(authentication.isAuthenticated()).isEqualTo(this.principal.isAuthenticated());
	}

	@Test
	public void constructorWhenClientIdProvidedThenCreated() {
		OidcClientRegistrationAuthenticationToken authentication = new OidcClientRegistrationAuthenticationToken(
				this.principal, "client-1");

		assertThat(authentication.getPrincipal()).isEqualTo(this.principal);
		assertThat(authentication.getCredentials().toString()).isEmpty();
		assertThat(authentication.getClientRegistration()).isNull();
		assertThat(authentication.getClientId()).isEqualTo("client-1");
		assertThat(authentication.isAuthenticated()).isEqualTo(this.principal.isAuthenticated());
	}

}
