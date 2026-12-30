/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.reactive.authentication.changinggenerateurl

import org.springframework.context.annotation.Configuration
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity
import org.springframework.security.config.web.server.ServerHttpSecurity
import org.springframework.security.config.web.server.invoke
import org.springframework.security.web.server.SecurityWebFilterChain

// tag::config[]
@Configuration
@EnableWebFluxSecurity
open class SecurityConfig {

    open fun springWebFilterChain(http: ServerHttpSecurity): SecurityWebFilterChain {
        return http {
            // ...
            formLogin { }
            oneTimeTokenLogin {
                tokenGeneratingUrl = "/ott/my-generate-url"
            }
        }
    }

}
// end::config[]