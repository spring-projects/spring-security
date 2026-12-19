/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.provider.service.authentication;

import org.junit.jupiter.api.Test;

import org.springframework.security.saml2.provider.service.registration.TestRelyingPartyRegistrations;
import org.springframework.util.SerializationUtils;

import static org.assertj.core.api.Assertions.assertThat;

class Saml2PostAuthenticationRequestTests {

	private static final String IDP_SSO_URL = "https://sso-url.example.com/IDP/SSO";

	@Test
	void serializeWhenDeserializeThenSameFields() {
		Saml2PostAuthenticationRequest authenticationRequest = getAuthenticationRequestBuilder().build();
		byte[] bytes = SerializationUtils.serialize(authenticationRequest);
		Saml2PostAuthenticationRequest deserializedAuthenticationRequest = (Saml2PostAuthenticationRequest) SerializationUtils
			.deserialize(bytes);
		assertThat(deserializedAuthenticationRequest).usingRecursiveComparison().isEqualTo(authenticationRequest);
	}

	@Test
	void serializeWhenDeserializeAndCompareToOtherThenNotSame() {
		Saml2PostAuthenticationRequest authenticationRequest = getAuthenticationRequestBuilder().build();
		Saml2PostAuthenticationRequest otherAuthenticationRequest = getAuthenticationRequestBuilder()
			.relayState("relay")
			.build();
		byte[] bytes = SerializationUtils.serialize(otherAuthenticationRequest);
		Saml2PostAuthenticationRequest deserializedAuthenticationRequest = (Saml2PostAuthenticationRequest) SerializationUtils
			.deserialize(bytes);
		assertThat(deserializedAuthenticationRequest).usingRecursiveComparison().isNotEqualTo(authenticationRequest);
	}

	private Saml2PostAuthenticationRequest.Builder getAuthenticationRequestBuilder() {
		return Saml2PostAuthenticationRequest
			.withRelyingPartyRegistration(TestRelyingPartyRegistrations.relyingPartyRegistration().build())
			.samlRequest("request")
			.authenticationRequestUri(IDP_SSO_URL);
	}

}
