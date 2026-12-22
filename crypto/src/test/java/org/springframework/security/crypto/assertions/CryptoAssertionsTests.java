/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.crypto.assertions;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * Tests for {@link CryptoAssertions} and {@link CryptoStringAssert}.
 */
class CryptoAssertionsTests {

	@Test
	void doesNotDecryptToPassesWhenSupplierThrows() {
		CryptoAssertions.assertThat((() -> {
			throw new RuntimeException("decrypt failed");
		})).doesNotDecryptTo("any");
	}

	@Test
	void doesNotDecryptToPassesWhenResultDiffersFromExpected() {
		CryptoAssertions.assertThat(() -> "other").doesNotDecryptTo("plaintext");
	}

	@Test
	void doesNotDecryptToFailsWhenResultEqualsExpected() {
		assertThatExceptionOfType(AssertionError.class)
			.isThrownBy(() -> CryptoAssertions.assertThat(() -> "plaintext").doesNotDecryptTo("plaintext"))
			.withMessageContaining("Expected supplier not to return <plaintext> but it did");
	}

}
