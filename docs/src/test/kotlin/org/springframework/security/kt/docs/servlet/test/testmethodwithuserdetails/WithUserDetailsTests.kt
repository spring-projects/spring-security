/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.test.testmethodwithuserdetails

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity
import org.springframework.security.config.core.MessageService
import org.springframework.security.core.userdetails.User
import org.springframework.security.core.userdetails.UserDetailsService
import org.springframework.security.kt.docs.servlet.test.testmethod.HelloMessageService
import org.springframework.security.provisioning.InMemoryUserDetailsManager
import org.springframework.security.test.context.support.WithUserDetails
import org.springframework.test.context.ContextConfiguration
import org.springframework.test.context.junit.jupiter.SpringExtension

@ExtendWith(SpringExtension::class)
@ContextConfiguration
class WithUserDetailsTests {

    @Autowired
    lateinit var messageService: MessageService

    // tag::user-details[]
    @Test
    @WithUserDetails
    fun getMessageWithUserDetails() {
        val message: String = messageService.message
        assertThat(message).contains("user")
    }
    // end::user-details[]

    // tag::user-details-custom-username[]
    @Test
    @WithUserDetails("customUsername")
    fun getMessageWithUserDetailsCustomUsername() {
        val message: String = messageService.message
        assertThat(message).contains("customUsername")
    }
    // end::user-details-custom-username[]

    @EnableMethodSecurity
    @Configuration
    open class Config {

        @Suppress("DEPRECATION")
        @Bean
        open fun userDetailsService(): UserDetailsService {
            val user1 = User.withDefaultPasswordEncoder()
                .username("user")
                .password("password")
                .build()
            val customUser = User.withDefaultPasswordEncoder()
                .username("customUsername")
                .password("password")
                .build()
            return InMemoryUserDetailsManager(user1, customUser)
        }

        @Bean
        open fun messageService(): MessageService {
            return HelloMessageService()
        }
    }
}
