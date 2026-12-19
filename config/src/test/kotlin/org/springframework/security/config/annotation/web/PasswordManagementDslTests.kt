/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.annotation.web

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
import org.springframework.security.config.test.SpringTestContext
import org.springframework.security.config.test.SpringTestContextExtension
import org.springframework.security.web.SecurityFilterChain
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.get

/**
 * Tests for [PasswordManagementDsl].
 *
 * @author Evgeniy Cheban
 */
@ExtendWith(SpringTestContextExtension::class)
class PasswordManagementDslTests {

    @JvmField
    val spring = SpringTestContext(this)

    @Autowired
    lateinit var mockMvc: MockMvc

    @Test
    fun `when change password page not set then default change password page used`() {
        this.spring.register(PasswordManagementWithDefaultChangePasswordPageConfig::class.java).autowire()

        this.mockMvc.get("/.well-known/change-password")
                .andExpect {
                    status { isFound() }
                    redirectedUrl("/change-password")
                }
    }

    @Configuration
    @EnableWebSecurity
    open class PasswordManagementWithDefaultChangePasswordPageConfig {
        @Bean
        open fun securityFilterChain(http: HttpSecurity): SecurityFilterChain {
            http {
                passwordManagement {}
            }
            return http.build()
        }
    }

    @Test
    fun `when change password page set then specified change password page used`() {
        this.spring.register(PasswordManagementWithCustomChangePasswordPageConfig::class.java).autowire()

        this.mockMvc.get("/.well-known/change-password")
                .andExpect {
                    status { isFound() }
                    redirectedUrl("/custom-change-password-page")
                }
    }

    @Configuration
    @EnableWebSecurity
    open class PasswordManagementWithCustomChangePasswordPageConfig {
        @Bean
        open fun securityFilterChain(http: HttpSecurity): SecurityFilterChain {
            http {
                passwordManagement {
                    changePasswordPage = "/custom-change-password-page"
                }
            }
            return http.build()
        }
    }
}
