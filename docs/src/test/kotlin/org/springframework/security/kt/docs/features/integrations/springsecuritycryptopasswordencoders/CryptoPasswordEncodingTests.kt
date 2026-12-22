/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.features.integrations.springsecuritycryptopasswordencoders

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder

class CryptoPasswordEncodingTests {

    // tag::bcrypt[]
    @Test
    fun bcryptPasswordEncoder() {
        // Create an encoder with strength 16
        val encoder = BCryptPasswordEncoder(16)
        val result: String? = encoder.encode("myPassword")
        assertTrue(encoder.matches("myPassword", result))
    }
    // end::bcrypt[]

    // tag::pbkdf2[]
    @Test
    fun pbkdf2PasswordEncoder() {
        // Create an encoder with all the defaults
        val encoder = Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v5_8()
        val result: String? = encoder.encode("myPassword")
        assertTrue(encoder.matches("myPassword", result))
    }
    // end::pbkdf2[]

}
