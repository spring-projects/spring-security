/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */
package org.springframework.security.kt.docs.reactive.configuration.customizerbeanordering

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.security.config.test.SpringTestContext
import org.springframework.security.config.test.SpringTestContextExtension
import org.springframework.security.test.web.reactive.server.SecurityMockServerConfigurers.mockUser
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user
import org.springframework.test.web.reactive.server.WebTestClient
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.get
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders
import org.springframework.test.web.servlet.result.MockMvcResultMatchers

/**
 *
 */
@ExtendWith(SpringTestContextExtension::class)
class CustomizerBeanOrderingTests {
    @JvmField
    val spring = SpringTestContext(this)

    @Autowired
    lateinit var webTest: WebTestClient

    @Test
    fun authorizationOrdered() {
        this.spring.register(CustomizerBeanOrderingConfiguration::class.java).autowire()
        // @formatter:off
        this.webTest.mutateWith(mockUser("admin").roles("ADMIN"))
            .get()
            .uri("https://localhost/admins/1")
            .exchange()
            .expectStatus().isOk
        this.webTest.mutateWith(mockUser("user").roles("USER"))
            .get()
            .uri("https://localhost/admins/1")
            .exchange()
            .expectStatus().isForbidden
        this.webTest.mutateWith(mockUser("user").roles("USER"))
            .get()
            .uri("https://localhost/users/1")
            .exchange()
            .expectStatus().isOk
        this.webTest.mutateWith(mockUser("user").roles("OTHER"))
            .get()
            .uri("https://localhost/users/1")
            .exchange()
             .expectStatus().isForbidden
        this.webTest.mutateWith(mockUser("other").roles("OTHER"))
            .get()
            .uri("https://localhost/other")
            .exchange()
            .expectStatus().isOk
        // @formatter:on
    }
}
