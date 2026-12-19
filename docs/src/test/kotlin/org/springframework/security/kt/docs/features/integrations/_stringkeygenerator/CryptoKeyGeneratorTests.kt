/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.features.integrations._stringkeygenerator

import org.junit.jupiter.api.Test
import org.springframework.security.crypto.keygen.KeyGenerators

class CryptoKeyGeneratorTests {

    // tag::string-key-generator[]
    @Test
    fun stringKeyGenerator() {
        KeyGenerators.string()
    }
    // end::string-key-generator[]

}
