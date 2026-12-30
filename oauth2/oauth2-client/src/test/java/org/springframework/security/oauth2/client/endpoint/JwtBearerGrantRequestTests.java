/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.oauth2.client.endpoint;

import org.junit.jupiter.api.Test;

import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.client.registration.TestClientRegistrations;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.TestJwts;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

/**
 * Tests for {@link JwtBearerGrantRequest}.
 *
 * @author Hassene Laaribi
 */
public class JwtBearerGrantRequestTests {

	private final ClientRegistration clientRegistration = TestClientRegistrations.clientRegistration()
		.authorizationGrantType(AuthorizationGrantType.JWT_BEARER)
		.build();

	private final Jwt jwtAssertion = TestJwts.jwt().build();

	@Test
	public void constructorWhenClientRegistrationIsNullThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new JwtBearerGrantRequest(null, this.jwtAssertion))
			.withMessage("clientRegistration cannot be null");
	}

	@Test
	public void constructorWhenJwtIsNullThenThrowIllegalArgumentException() {
		assertThatIllegalArgumentException().isThrownBy(() -> new JwtBearerGrantRequest(this.clientRegistration, null))
			.withMessage("jwt cannot be null");
	}

	@Test
	public void constructorWhenClientRegistrationInvalidGrantTypeThenThrowIllegalArgumentException() {
		ClientRegistration registration = TestClientRegistrations.clientCredentials().build();
		assertThatIllegalArgumentException()
			.isThrownBy(() -> new JwtBearerGrantRequest(registration, this.jwtAssertion))
			.withMessage("clientRegistration.authorizationGrantType must be AuthorizationGrantType.JWT_BEARER");
	}

	@Test
	public void constructorWhenValidParametersProvidedThenCreated() {
		JwtBearerGrantRequest jwtBearerGrantRequest = new JwtBearerGrantRequest(this.clientRegistration,
				this.jwtAssertion);
		assertThat(jwtBearerGrantRequest.getGrantType()).isEqualTo(AuthorizationGrantType.JWT_BEARER);
		assertThat(jwtBearerGrantRequest.getClientRegistration()).isSameAs(this.clientRegistration);
		assertThat(jwtBearerGrantRequest.getJwt()).isSameAs(this.jwtAssertion);
	}

}
