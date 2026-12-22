/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.features.authentication.authenticationpasswordstoragedepgettingstarted

import org.springframework.security.core.userdetails.User
import org.springframework.security.core.userdetails.UserDetails

class WithDefaultPasswordEncoderUsage {

    @Suppress("DEPRECATION")
    fun createSingleUser(): UserDetails {
        // tag::createSingleUser[]
        val user = User.withDefaultPasswordEncoder()
            .username("user")
            .password("password")
            .roles("user")
            .build()
        println(user.password)
        // {argon2@SpringSecurity_v7_3}$argon2id$v=19$m=19456,t=2,p=1$/o2RXQWEBGirsYdTJXZ88g$W0x4/B56PZKqdfjG2+4M87y/c7h2Hw6A+/ACqy4EBSE
        // end::createSingleUser[]
        return user
    }

    @Suppress("DEPRECATION")
    fun createMultipleUsers(): List<UserDetails> {
        // tag::createMultipleUsers[]
        val users = User.withDefaultPasswordEncoder()
        val user = users
            .username("user")
            .password("password")
            .roles("USER")
            .build()
        val admin = users
            .username("admin")
            .password("password")
            .roles("USER", "ADMIN")
            .build()
        // end::createMultipleUsers[]
        return listOf(user, admin)
    }
}
