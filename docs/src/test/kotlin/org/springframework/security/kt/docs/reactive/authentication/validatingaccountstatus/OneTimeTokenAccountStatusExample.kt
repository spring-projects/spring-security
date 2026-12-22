/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.reactive.authentication.validatingaccountstatus

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.authentication.AccountStatusUserDetailsChecker
import org.springframework.security.authentication.ott.reactive.OneTimeTokenReactiveAuthenticationManager
import org.springframework.security.authentication.ott.reactive.ReactiveOneTimeTokenService
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity
import org.springframework.security.config.web.server.ServerHttpSecurity
import org.springframework.security.config.web.server.invoke
import org.springframework.security.core.userdetails.ReactiveUserDetailsService
import org.springframework.security.web.server.SecurityWebFilterChain

@EnableWebFluxSecurity
@Configuration(proxyBeanMethods = false)
class OneTimeTokenAccountStatusExample {

    @Bean
    fun filterChain(
        http: ServerHttpSecurity,
        oneTimeTokenAuthenticationManager: OneTimeTokenReactiveAuthenticationManager
    ): SecurityWebFilterChain {
        // @formatter:off
        return http {
            // ...
            formLogin { }
            oneTimeTokenLogin {
                authenticationManager = oneTimeTokenAuthenticationManager
            }
        }
        // @formatter:on
    }

    // tag::userDetailsChecker[]
    @Bean
    fun oneTimeTokenAuthenticationManager(
        oneTimeTokenService: ReactiveOneTimeTokenService,
        userDetailsService: ReactiveUserDetailsService
    ): OneTimeTokenReactiveAuthenticationManager {
        val authenticationManager = OneTimeTokenReactiveAuthenticationManager(oneTimeTokenService, userDetailsService)
        authenticationManager.setUserDetailsChecker(AccountStatusUserDetailsChecker())
        return authenticationManager
    }
    // end::userDetailsChecker[]

}
