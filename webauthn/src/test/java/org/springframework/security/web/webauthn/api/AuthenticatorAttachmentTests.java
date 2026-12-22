/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Verifies that {@link AuthenticatorAttachment} correctly restores singleton identity
 * after Java deserialization. This class already implements {@code readResolve()} and
 * serves as the reference for the pattern required by the other pseudo-enum types.
 */
class AuthenticatorAttachmentTests {

	@Test
	void platformWhenDeserializedThenSameAsConstant() {
		assertThat(SerializationTestUtils.serializeAndDeserialize(AuthenticatorAttachment.PLATFORM))
			.isSameAs(AuthenticatorAttachment.PLATFORM);
	}

	@Test
	void crossPlatformWhenDeserializedThenSameAsConstant() {
		assertThat(SerializationTestUtils.serializeAndDeserialize(AuthenticatorAttachment.CROSS_PLATFORM))
			.isSameAs(AuthenticatorAttachment.CROSS_PLATFORM);
	}

}
