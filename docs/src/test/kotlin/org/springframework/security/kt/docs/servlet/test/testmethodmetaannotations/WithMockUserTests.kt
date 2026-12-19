/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.test.testmethodmetaannotations

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity
import org.springframework.security.config.core.MessageService
import org.springframework.security.kt.docs.servlet.test.testmethod.HelloMessageService
import org.springframework.security.test.context.support.WithMockUser
import org.springframework.test.context.ContextConfiguration
import org.springframework.test.context.junit.jupiter.SpringExtension

@ExtendWith(SpringExtension::class)
@ContextConfiguration
class WithMockUserTests {

    @Autowired
    lateinit var messageService: MessageService

    @Test
    // tag::snippet[]
    @WithMockUser(username = "admin", roles = ["USER", "ADMIN"])
    // end::snippet[]
    fun getMessageWithMockUserAdminRoles() {
        val message = messageService.message
        assertThat(message)
            .contains("admin")
            .contains("ROLE_ADMIN")
            .contains("ROLE_USER")
    }

    @EnableMethodSecurity
    @Configuration
    open class Config {
        @Bean
        open fun messageService(): MessageService {
            return HelloMessageService()
        }
    }
}
