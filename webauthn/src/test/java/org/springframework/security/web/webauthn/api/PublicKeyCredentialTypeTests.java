/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PublicKeyCredentialTypeTests {

	@Test
	void publicKeyWhenDeserializedThenSameAsConstant() {
		assertThat(SerializationTestUtils.serializeAndDeserialize(PublicKeyCredentialType.PUBLIC_KEY))
			.isSameAs(PublicKeyCredentialType.PUBLIC_KEY);
	}

	@Test
	void publicKeyWhenSameValueThenEquals() {
		PublicKeyCredentialType first = PublicKeyCredentialType.valueOf("custom");
		PublicKeyCredentialType second = PublicKeyCredentialType.valueOf("custom");
		assertThat(first).isEqualTo(second);
	}

	@Test
	void publicKeyWhenSameValueThenHashCodeMatches() {
		PublicKeyCredentialType first = PublicKeyCredentialType.valueOf("custom");
		PublicKeyCredentialType second = PublicKeyCredentialType.valueOf("custom");
		assertThat(first).hasSameHashCodeAs(second);
	}

	@Test
	void publicKeyWhenDifferentValueThenNotEquals() {
		assertThat(PublicKeyCredentialType.valueOf("custom-1"))
			.isNotEqualTo(PublicKeyCredentialType.valueOf("custom-2"));
	}

}
