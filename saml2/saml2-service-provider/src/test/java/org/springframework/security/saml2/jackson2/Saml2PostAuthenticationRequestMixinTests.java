/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.saml2.jackson2;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import org.springframework.security.jackson2.SecurityJackson2Modules;
import org.springframework.security.saml2.provider.service.authentication.Saml2PostAuthenticationRequest;

import static org.assertj.core.api.Assertions.assertThat;

@SuppressWarnings("removal")
class Saml2PostAuthenticationRequestMixinTests {

	private ObjectMapper mapper;

	@BeforeEach
	void setUp() {
		this.mapper = new ObjectMapper();
		ClassLoader loader = getClass().getClassLoader();
		this.mapper.registerModules(SecurityJackson2Modules.getModules(loader));
	}

	@Test
	void shouldSerialize() throws Exception {
		Saml2PostAuthenticationRequest request = TestSaml2JsonPayloads.createDefaultSaml2PostAuthenticationRequest();

		String requestJson = this.mapper.writeValueAsString(request);

		JSONAssert.assertEquals(TestSaml2JsonPayloads.DEFAULT_POST_AUTH_REQUEST_JSON, requestJson, true);
	}

	@Test
	void shouldDeserialize() throws Exception {
		Saml2PostAuthenticationRequest authRequest = this.mapper
			.readValue(TestSaml2JsonPayloads.DEFAULT_POST_AUTH_REQUEST_JSON, Saml2PostAuthenticationRequest.class);

		assertThat(authRequest).isNotNull();
		assertThat(authRequest.getSamlRequest()).isEqualTo(TestSaml2JsonPayloads.SAML_REQUEST);
		assertThat(authRequest.getRelayState()).isEqualTo(TestSaml2JsonPayloads.RELAY_STATE);
		assertThat(authRequest.getAuthenticationRequestUri())
			.isEqualTo(TestSaml2JsonPayloads.AUTHENTICATION_REQUEST_URI);
		assertThat(authRequest.getRelyingPartyRegistrationId())
			.isEqualTo(TestSaml2JsonPayloads.RELYINGPARTY_REGISTRATION_ID);
		assertThat(authRequest.getId()).isEqualTo(TestSaml2JsonPayloads.ID);
	}

	@Test
	void shouldDeserializeWithNoRegistrationId() throws Exception {
		String json = TestSaml2JsonPayloads.DEFAULT_POST_AUTH_REQUEST_JSON.replace(
				"\"relyingPartyRegistrationId\": \"" + TestSaml2JsonPayloads.RELYINGPARTY_REGISTRATION_ID + "\",", "");

		Saml2PostAuthenticationRequest authRequest = this.mapper.readValue(json, Saml2PostAuthenticationRequest.class);

		assertThat(authRequest).isNotNull();
		assertThat(authRequest.getSamlRequest()).isEqualTo(TestSaml2JsonPayloads.SAML_REQUEST);
		assertThat(authRequest.getRelayState()).isEqualTo(TestSaml2JsonPayloads.RELAY_STATE);
		assertThat(authRequest.getAuthenticationRequestUri())
			.isEqualTo(TestSaml2JsonPayloads.AUTHENTICATION_REQUEST_URI);
		assertThat(authRequest.getRelyingPartyRegistrationId()).isNull();
		assertThat(authRequest.getId()).isEqualTo(TestSaml2JsonPayloads.ID);
	}

	@Test
	void shouldDeserializeWithNoId() throws Exception {
		String json = TestSaml2JsonPayloads.DEFAULT_POST_AUTH_REQUEST_JSON
			.replace(", \"id\": \"" + TestSaml2JsonPayloads.ID + "\"", "");

		Saml2PostAuthenticationRequest authRequest = this.mapper.readValue(json, Saml2PostAuthenticationRequest.class);

		assertThat(authRequest).isNotNull();
		assertThat(authRequest.getSamlRequest()).isEqualTo(TestSaml2JsonPayloads.SAML_REQUEST);
		assertThat(authRequest.getRelayState()).isEqualTo(TestSaml2JsonPayloads.RELAY_STATE);
		assertThat(authRequest.getAuthenticationRequestUri())
			.isEqualTo(TestSaml2JsonPayloads.AUTHENTICATION_REQUEST_URI);
		assertThat(authRequest.getRelyingPartyRegistrationId())
			.isEqualTo(TestSaml2JsonPayloads.RELYINGPARTY_REGISTRATION_ID);
		assertThat(authRequest.getId()).isNull();
	}

}
