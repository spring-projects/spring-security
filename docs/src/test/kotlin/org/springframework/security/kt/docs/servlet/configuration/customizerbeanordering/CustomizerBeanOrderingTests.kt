/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */
package org.springframework.security.kt.docs.servlet.configuration.customizerbeanordering

import org.junit.jupiter.api.Test
import org.junit.jupiter.api.extension.ExtendWith
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.security.config.test.SpringTestContext
import org.springframework.security.config.test.SpringTestContextExtension
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user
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
    val spring = SpringTestContext(this).mockMvcAfterSpringSecurityOk()

    @Autowired
    lateinit var mockMvc: MockMvc

    @Test
    fun authorizationOrdered() {
        this.spring.register(CustomizerBeanOrderingConfiguration::class.java).autowire()
        // @formatter:off
        this.mockMvc.get("https://localhost/admins/1") {
            with(user("admin").roles("ADMIN"))
        }.andExpect {
            status { isOk() }
        }
        this.mockMvc.get("https://localhost/admins/1") {
            with(user("user").roles("USER"))
        }.andExpect {
            status { isForbidden() }
        }
        this.mockMvc.get("https://localhost/users/1") {
            with(user("user").roles("USER"))
        }.andExpect {
            status { isOk() }
        }
        this.mockMvc.get("https://localhost/users/1") {
            with(user("noUserRole").roles("OTHER"))
        }.andExpect {
            status { isForbidden() }
        }
        this.mockMvc.get("https://localhost/other") {
            with(user("authenticated").roles("OTHER"))
        }.andExpect {
            status { isOk() }
        }
        // @formatter:on
    }
}
