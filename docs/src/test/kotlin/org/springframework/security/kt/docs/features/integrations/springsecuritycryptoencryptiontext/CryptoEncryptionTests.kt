/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.features.integrations.springsecuritycryptoencryptiontext

import org.junit.jupiter.api.Test
import org.springframework.security.crypto.encrypt.AesCbcBytesEncryptor
import org.springframework.security.crypto.keygen.KeyGenerators

class CryptoEncryptionTests {

    // tag::aes-cbc-bytes-encryptor[]
    @Test
    fun aesCbcBytesEncryptor() {
        val salt = KeyGenerators.string().generateKey()
        AesCbcBytesEncryptor.withPassword("password", salt).build()
    }
    // end::aes-cbc-bytes-encryptor[]

}
