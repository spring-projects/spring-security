/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PublicKeyCredentialRequestOptionsTests {

	@Test
	void userVerificationRequiredWhenDeserializedThenSameAsConstant() {
		PublicKeyCredentialRequestOptions options = TestPublicKeyCredentialRequestOptions.create()
			.userVerification(UserVerificationRequirement.REQUIRED)
			.build();
		PublicKeyCredentialRequestOptions deserialized = SerializationTestUtils.serializeAndDeserialize(options);
		assertThat(deserialized.getUserVerification()).isSameAs(UserVerificationRequirement.REQUIRED);
	}

	@Test
	void userVerificationPreferredWhenDeserializedThenSameAsConstant() {
		PublicKeyCredentialRequestOptions options = TestPublicKeyCredentialRequestOptions.create()
			.userVerification(UserVerificationRequirement.PREFERRED)
			.build();
		PublicKeyCredentialRequestOptions deserialized = SerializationTestUtils.serializeAndDeserialize(options);
		assertThat(deserialized.getUserVerification()).isSameAs(UserVerificationRequirement.PREFERRED);
	}

}
