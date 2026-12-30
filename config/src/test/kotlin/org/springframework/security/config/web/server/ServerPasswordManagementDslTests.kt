/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.config.web.server

import org.apache.http.HttpHeaders
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.context.ApplicationContext
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity
import org.springframework.security.config.test.SpringTestContext
import org.springframework.security.config.test.SpringTestContextExtension
import org.springframework.security.web.server.SecurityWebFilterChain
import org.springframework.test.web.reactive.server.WebTestClient
import org.springframework.web.reactive.config.EnableWebFlux

/**
 * Tests for [ServerPasswordManagementDsl].
 *
 * @author Evgeniy Cheban
 */
@ExtendWith(SpringTestContextExtension::class)
class ServerPasswordManagementDslTests {

    @JvmField
    val spring = SpringTestContext(this)

    private lateinit var client: WebTestClient

    @Autowired
    fun setup(context: ApplicationContext) {
        this.client = WebTestClient
                .bindToApplicationContext(context)
                .configureClient()
                .build()
    }

    @Test
    fun `when change password page not set then default change password page used`() {
        this.spring.register(PasswordManagementWithDefaultChangePasswordPageConfig::class.java).autowire()

        this.client.get()
                .uri("/.well-known/change-password")
                .exchange()
                .expectStatus().isFound
                .expectHeader().valueEquals(HttpHeaders.LOCATION, "/change-password")
    }

    @Configuration
    @EnableWebFluxSecurity
    @EnableWebFlux
    open class PasswordManagementWithDefaultChangePasswordPageConfig {
        @Bean
        open fun springWebFilterChain(http: ServerHttpSecurity): SecurityWebFilterChain {
            return http {
                passwordManagement {}
            }
        }
    }

    @Test
    fun `when change password page set then specified change password page used`() {
        this.spring.register(PasswordManagementWithCustomChangePasswordPageConfig::class.java).autowire()

        this.client.get()
                .uri("/.well-known/change-password")
                .exchange()
                .expectStatus().isFound
                .expectHeader().valueEquals(HttpHeaders.LOCATION, "/custom-change-password-page")
    }

    @Configuration
    @EnableWebFluxSecurity
    @EnableWebFlux
    open class PasswordManagementWithCustomChangePasswordPageConfig {
        @Bean
        open fun springWebFilterChain(http: ServerHttpSecurity): SecurityWebFilterChain {
            return http {
                passwordManagement {
                    changePasswordPage = "/custom-change-password-page"
                }
            }
        }
    }
}
