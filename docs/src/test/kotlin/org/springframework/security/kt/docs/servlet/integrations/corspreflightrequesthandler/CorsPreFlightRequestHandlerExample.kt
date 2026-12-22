/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.integrations.corspreflightrequesthandler

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
import org.springframework.security.config.annotation.web.invoke
import org.springframework.security.web.SecurityFilterChain
import org.springframework.web.cors.PreFlightRequestHandler

@Configuration
@EnableWebSecurity
class CorsPreFlightRequestHandlerExample {

    @Bean
    fun preFlightRequestHandler(): PreFlightRequestHandler {
        return PreFlightRequestHandler { _, _ ->
            // custom preflight handling (for example, write CORS headers or complete the response)
        }
    }

    // tag::preflightRequestHandler[]
    @Bean
    fun springSecurity(http: HttpSecurity, preFlightRequestHandler: PreFlightRequestHandler): SecurityFilterChain {
        http {
            authorizeHttpRequests {
                authorize(anyRequest, authenticated)
            }
            cors {
                this.preFlightRequestHandler = preFlightRequestHandler
            }
        }
        return http.build()
    }
    // end::preflightRequestHandler[]

}
