/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.web.webauthn.api;

import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class COSEAlgorithmIdentifierTests {

	@Test
	void valuesContainsAll() {
		List<COSEAlgorithmIdentifier> allMembers = Arrays.stream(COSEAlgorithmIdentifier.class.getFields())
			.filter((f) -> f.getType().isAssignableFrom(COSEAlgorithmIdentifier.class))
			.map((f) -> (COSEAlgorithmIdentifier) getValue(f))
			.collect(Collectors.toUnmodifiableList());
		assertThat(COSEAlgorithmIdentifier.values()).containsExactlyInAnyOrderElementsOf(allMembers);
	}

	private <T> T getValue(Field f) {
		try {
			return (T) f.get(null);
		}
		catch (IllegalAccessException ex) {
			throw new RuntimeException(ex);
		}
	}

}
