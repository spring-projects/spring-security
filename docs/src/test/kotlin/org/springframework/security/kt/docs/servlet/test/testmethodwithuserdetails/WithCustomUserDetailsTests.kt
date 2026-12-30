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
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.core.userdetails.UserDetails
import org.springframework.security.core.userdetails.UserDetailsService
import org.springframework.security.core.userdetails.UsernameNotFoundException
import org.springframework.security.docs.servlet.test.testmethodwithsecuritycontext.CustomUserDetails
import org.springframework.security.kt.docs.servlet.test.testmethod.HelloMessageService
import org.springframework.security.test.context.support.WithUserDetails
import org.springframework.test.context.ContextConfiguration
import org.springframework.test.context.junit.jupiter.SpringExtension

@ExtendWith(SpringExtension::class)
@ContextConfiguration
class WithCustomUserDetailsTests {

    @Autowired
    lateinit var messageService: MessageService

    // tag::custom-user-details-service[]
    @Test
    @WithUserDetails(value = "customUsername", userDetailsServiceBeanName = "myUserDetailsService")
    fun getMessageWithUserDetailsServiceBeanName() {
        val message: String = messageService.getMessage()
        assertThat(message).contains("customUsername");
        val principal = SecurityContextHolder.getContext().authentication!!.principal
        assertThat(principal).isInstanceOf(CustomUserDetails::class.java)
    }
    // end::custom-user-details-service[]

    @EnableMethodSecurity
    @Configuration
    open class Config {

        @Bean
        open fun myUserDetailsService(): UserDetailsService {
            return CustomUserDetailsService()
        }

        @Bean
        open fun messageService(): MessageService {
            return HelloMessageService()
        }
    }

    open class CustomUserDetailsService : UserDetailsService {

        @Throws(UsernameNotFoundException::class)
        override fun loadUserByUsername(username: String): UserDetails {
            return CustomUserDetails("name", username)
        }
    }

}
