/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.authentication.validatingaccountstatus

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.authentication.AccountStatusUserDetailsChecker
import org.springframework.security.authentication.ott.OneTimeTokenAuthenticationProvider
import org.springframework.security.authentication.ott.OneTimeTokenService
import org.springframework.security.config.annotation.web.builders.HttpSecurity
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity
import org.springframework.security.config.annotation.web.invoke
import org.springframework.security.core.userdetails.UserDetailsService
import org.springframework.security.web.SecurityFilterChain

@EnableWebSecurity
@Configuration(proxyBeanMethods = false)
class OneTimeTokenAccountStatusExample {

    @Bean
    fun filterChain(
        http: HttpSecurity,
        oneTimeTokenAuthenticationProvider: OneTimeTokenAuthenticationProvider
    ): SecurityFilterChain {
        // @formatter:off
        http {
            // ...
            formLogin { }
            oneTimeTokenLogin {
                authenticationProvider = oneTimeTokenAuthenticationProvider
            }
        }
        // @formatter:on
        return http.build()
    }

    // tag::userDetailsChecker[]
    @Bean
    fun oneTimeTokenAuthenticationProvider(
        oneTimeTokenService: OneTimeTokenService,
        userDetailsService: UserDetailsService
    ): OneTimeTokenAuthenticationProvider {
        val provider = OneTimeTokenAuthenticationProvider(oneTimeTokenService, userDetailsService)
        provider.setUserDetailsChecker(AccountStatusUserDetailsChecker())
        return provider
    }
    // end::userDetailsChecker[]

}
