/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class UserVerificationRequirementTests {

	@Test
	void requiredWhenDeserializedThenSameAsConstant() {
		assertThat(SerializationTestUtils.serializeAndDeserialize(UserVerificationRequirement.REQUIRED))
			.isSameAs(UserVerificationRequirement.REQUIRED);
	}

	@Test
	void preferredWhenDeserializedThenSameAsConstant() {
		assertThat(SerializationTestUtils.serializeAndDeserialize(UserVerificationRequirement.PREFERRED))
			.isSameAs(UserVerificationRequirement.PREFERRED);
	}

	@Test
	void discouragedWhenDeserializedThenSameAsConstant() {
		assertThat(SerializationTestUtils.serializeAndDeserialize(UserVerificationRequirement.DISCOURAGED))
			.isSameAs(UserVerificationRequirement.DISCOURAGED);
	}

	@Test
	void requiredWhenSameValueThenEquals() {
		assertThat(new UserVerificationRequirement("required")).isEqualTo(UserVerificationRequirement.REQUIRED);
	}

	@Test
	void requiredWhenSameValueThenHashCodeMatches() {
		assertThat(new UserVerificationRequirement("required")).hasSameHashCodeAs(UserVerificationRequirement.REQUIRED);
	}

	@Test
	void requiredWhenDifferentValueThenNotEquals() {
		assertThat(UserVerificationRequirement.REQUIRED).isNotEqualTo(UserVerificationRequirement.PREFERRED);
	}

}
