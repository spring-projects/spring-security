/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.test.testmethod

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity
import org.springframework.security.config.core.MessageService
import org.springframework.security.core.authority.AuthorityUtils
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.test.context.ContextConfiguration
import org.springframework.test.context.junit.jupiter.SpringExtension

@ExtendWith(SpringExtension::class)
@ContextConfiguration
class HelloServiceTests {

    @Autowired
    lateinit var messageService: MessageService

    @BeforeEach
    fun setup() {
        val user = UsernamePasswordAuthenticationToken.authenticated(
            "user",
            "password",
            AuthorityUtils.createAuthorityList("ROLE_USER")
        )
        SecurityContextHolder.getContext().authentication = user
    }

    @Test
    fun helloServiceTest() {
        assertThat(messageService.message)
            .contains("user")
            .contains("ROLE_USER")
    }

    @EnableMethodSecurity(prePostEnabled = true, jsr250Enabled = true)
    @Configuration
    open class Config {
        @Bean
        open fun messageService(): MessageService {
            return HelloMessageService()
        }
    }
}
