/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.docs.features.integrations._byteskeygenerator;

import org.junit.jupiter.api.Test;

import org.springframework.security.crypto.keygen.BytesKeyGenerator;
import org.springframework.security.crypto.keygen.KeyGenerators;

import static org.assertj.core.api.Assertions.assertThat;

class CryptoKeyGeneratorTests {

	// tag::bytes-key-generator[]
	@Test
	void bytesKeyGenerator() {
		BytesKeyGenerator generator = KeyGenerators.secureRandom();
		byte[] key = generator.generateKey();
		assertThat(key).hasSize(8);
	}
	// end::bytes-key-generator[]

	// tag::bytes-key-generator-custom-length[]
	@Test
	void bytesKeyGeneratorCustomLength() {
		KeyGenerators.secureRandom(16);
	}
	// end::bytes-key-generator-custom-length[]

	// tag::bytes-key-generator-shared[]
	@Test
	void bytesKeyGeneratorShared() {
		KeyGenerators.shared(16);
	}
	// end::bytes-key-generator-shared[]

}
