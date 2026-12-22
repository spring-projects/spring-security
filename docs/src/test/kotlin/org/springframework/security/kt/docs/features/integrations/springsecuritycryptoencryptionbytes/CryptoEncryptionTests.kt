/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.features.integrations.springsecuritycryptoencryptionbytes

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.security.crypto.encrypt.AesCbcBytesEncryptor
import org.springframework.security.crypto.encrypt.AesGcmBytesEncryptor
import org.springframework.security.crypto.keygen.KeyGenerators

class CryptoEncryptionTests {

    // tag::bytes-encryptor[]
    @Test
    fun bytesEncryptor() {
        val salt = KeyGenerators.string().generateKey()
        AesGcmBytesEncryptor.withPassword("password", salt).build()
    }
    // end::bytes-encryptor[]

    // tag::generate-salt[]
    @Test
    fun generateSalt() {
        val salt = KeyGenerators.string().generateKey() // generates a random 8-byte salt that is then hex-encoded
        assertThat(salt).isNotEmpty()
    }
    // end::generate-salt[]

    // tag::aes-cbc-bytes-encryptor[]
    @Test
    fun aesCbcBytesEncryptor() {
        val salt = KeyGenerators.string().generateKey()
        AesCbcBytesEncryptor.withPassword("password", salt).build()
    }
    // end::aes-cbc-bytes-encryptor[]

}
