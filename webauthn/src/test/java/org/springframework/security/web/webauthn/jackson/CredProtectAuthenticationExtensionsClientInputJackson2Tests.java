/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.jackson;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import org.springframework.security.web.webauthn.api.CredProtectAuthenticationExtensionsClientInput;
import org.springframework.security.web.webauthn.api.ImmutableAuthenticationExtensionsClientInputs;

/**
 * Test Jackson serialization of CredProtectAuthenticationExtensionsClientInput
 *
 * @author Rob Winch
 */
@SuppressWarnings("removal")
class CredProtectAuthenticationExtensionsClientInputJackson2Tests {

	private ObjectMapper mapper;

	@BeforeEach
	void setup() {
		this.mapper = new ObjectMapper();
		this.mapper.registerModule(new WebauthnJackson2Module());
	}

	@Test
	void writeAuthenticationExtensionsClientInputsWhenCredProtectUserVerificationOptional() throws Exception {
		String expected = """
					{
						"credentialProtectionPolicy": "userVerificationOptional",
						"enforceCredentialProtectionPolicy": true
					}
				""";

		CredProtectAuthenticationExtensionsClientInput.CredProtect credProtect = new CredProtectAuthenticationExtensionsClientInput.CredProtect(
				CredProtectAuthenticationExtensionsClientInput.CredProtect.ProtectionPolicy.USER_VERIFICATION_OPTIONAL,
				true);
		CredProtectAuthenticationExtensionsClientInput credProtectInput = new CredProtectAuthenticationExtensionsClientInput(
				credProtect);
		ImmutableAuthenticationExtensionsClientInputs clientInputs = new ImmutableAuthenticationExtensionsClientInputs(
				credProtectInput);

		String actual = this.mapper.writeValueAsString(clientInputs);

		JSONAssert.assertEquals(expected, actual, false);
	}

	@Test
	void writeAuthenticationExtensionsClientInputsWhenCredProtectUserVerificationOptionalWithCredentialIdList()
			throws Exception {
		String expected = """
					{
						"credentialProtectionPolicy": "userVerificationOptionalWithCredentialIdList",
						"enforceCredentialProtectionPolicy": true
					}
				""";

		CredProtectAuthenticationExtensionsClientInput.CredProtect credProtect = new CredProtectAuthenticationExtensionsClientInput.CredProtect(
				CredProtectAuthenticationExtensionsClientInput.CredProtect.ProtectionPolicy.USER_VERIFICATION_OPTIONAL_WITH_CREDENTIAL_ID_LIST,
				true);
		CredProtectAuthenticationExtensionsClientInput credProtectInput = new CredProtectAuthenticationExtensionsClientInput(
				credProtect);
		ImmutableAuthenticationExtensionsClientInputs clientInputs = new ImmutableAuthenticationExtensionsClientInputs(
				credProtectInput);

		String actual = this.mapper.writeValueAsString(clientInputs);

		JSONAssert.assertEquals(expected, actual, false);
	}

	@Test
	void writeAuthenticationExtensionsClientInputsWhenCredProtectUserVerificationRequired() throws Exception {
		String expected = """
					{
						"credentialProtectionPolicy": "userVerificationRequired",
						"enforceCredentialProtectionPolicy": true
					}
				""";

		CredProtectAuthenticationExtensionsClientInput.CredProtect credProtect = new CredProtectAuthenticationExtensionsClientInput.CredProtect(
				CredProtectAuthenticationExtensionsClientInput.CredProtect.ProtectionPolicy.USER_VERIFICATION_REQUIRED,
				true);
		CredProtectAuthenticationExtensionsClientInput credProtectInput = new CredProtectAuthenticationExtensionsClientInput(
				credProtect);
		ImmutableAuthenticationExtensionsClientInputs clientInputs = new ImmutableAuthenticationExtensionsClientInputs(
				credProtectInput);

		String actual = this.mapper.writeValueAsString(clientInputs);

		JSONAssert.assertEquals(expected, actual, false);
	}

	@Test
	void writeAuthenticationExtensionsClientInputsWhenEnforceCredentialProtectionPolicyTrue() throws Exception {
		String expected = """
					{
						"credentialProtectionPolicy": "userVerificationOptional",
						"enforceCredentialProtectionPolicy": true
					}
				""";

		CredProtectAuthenticationExtensionsClientInput.CredProtect credProtect = new CredProtectAuthenticationExtensionsClientInput.CredProtect(
				CredProtectAuthenticationExtensionsClientInput.CredProtect.ProtectionPolicy.USER_VERIFICATION_OPTIONAL,
				true);
		CredProtectAuthenticationExtensionsClientInput credProtectInput = new CredProtectAuthenticationExtensionsClientInput(
				credProtect);
		ImmutableAuthenticationExtensionsClientInputs clientInputs = new ImmutableAuthenticationExtensionsClientInputs(
				credProtectInput);

		String actual = this.mapper.writeValueAsString(clientInputs);

		JSONAssert.assertEquals(expected, actual, false);
	}

	@Test
	void writeAuthenticationExtensionsClientInputsWhenEnforceCredentialProtectionPolicyFalse() throws Exception {
		String expected = """
					{
						"credentialProtectionPolicy": "userVerificationOptional",
						"enforceCredentialProtectionPolicy": false
					}
				""";

		CredProtectAuthenticationExtensionsClientInput.CredProtect credProtect = new CredProtectAuthenticationExtensionsClientInput.CredProtect(
				CredProtectAuthenticationExtensionsClientInput.CredProtect.ProtectionPolicy.USER_VERIFICATION_OPTIONAL,
				false);
		CredProtectAuthenticationExtensionsClientInput credProtectInput = new CredProtectAuthenticationExtensionsClientInput(
				credProtect);
		ImmutableAuthenticationExtensionsClientInputs clientInputs = new ImmutableAuthenticationExtensionsClientInputs(
				credProtectInput);

		String actual = this.mapper.writeValueAsString(clientInputs);

		JSONAssert.assertEquals(expected, actual, false);
	}

}
