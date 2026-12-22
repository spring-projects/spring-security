/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */
package org.springframework.security.kt.docs.servlet.authentication.servlet509config

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
import org.springframework.security.config.annotation.web.invoke
import org.springframework.security.core.userdetails.User
import org.springframework.security.core.userdetails.UserDetailsService
import org.springframework.security.provisioning.InMemoryUserDetailsManager
import org.springframework.security.web.DefaultSecurityFilterChain
import org.springframework.security.web.authentication.preauth.x509.SubjectX500PrincipalExtractor
import org.springframework.web.servlet.config.annotation.EnableWebMvc

/**
 * Demonstrates custom configuration for x509 reactive configuration.
 *
 * @author Rob Winch
 */
@EnableWebMvc
@EnableWebSecurity
@Configuration(proxyBeanMethods = false)
class CustomX509Configuration {
    // tag::springSecurity[]
    @Bean
    fun springSecurity(http: HttpSecurity): DefaultSecurityFilterChain? {
        val principalExtractor = SubjectX500PrincipalExtractor()
        principalExtractor.setExtractPrincipalNameFromEmail(true)

        // @formatter:off
        http {
            authorizeHttpRequests {
                authorize(anyRequest, authenticated)
            }
            x509 {
                x509PrincipalExtractor = principalExtractor
            }
        }
        return http.build()
    }
    // end::springSecurity[]

    @Bean
    fun userDetailsService(): UserDetailsService {
        // @formatter:off
        val user = User
            .withUsername("luke@monkeymachine")
            .password("password")
            .roles("USER")
            .build()
        // @formatter:on
        return InMemoryUserDetailsManager(user)
    }
}
