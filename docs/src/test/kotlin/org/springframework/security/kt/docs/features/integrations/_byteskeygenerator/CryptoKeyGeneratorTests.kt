/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.features.integrations._byteskeygenerator

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.security.crypto.keygen.KeyGenerators

class CryptoKeyGeneratorTests {

    // tag::bytes-key-generator[]
    @Test
    fun bytesKeyGenerator() {
        val generator = KeyGenerators.secureRandom()
        val key = generator.generateKey()
        assertThat(key).hasSize(8)
    }
    // end::bytes-key-generator[]

    // tag::bytes-key-generator-custom-length[]
    @Test
    fun bytesKeyGeneratorCustomLength() {
        KeyGenerators.secureRandom(16)
    }
    // end::bytes-key-generator-custom-length[]

    // tag::bytes-key-generator-shared[]
    @Test
    fun bytesKeyGeneratorShared() {
        KeyGenerators.shared(16)
    }
    // end::bytes-key-generator-shared[]

}
