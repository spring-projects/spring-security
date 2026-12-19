/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.reactive.authentication.customizegeneratetokenrequest

import org.springframework.context.annotation.Bean
import org.springframework.security.web.server.authentication.ott.DefaultServerGenerateOneTimeTokenRequestResolver
import org.springframework.security.web.server.authentication.ott.ServerGenerateOneTimeTokenRequestResolver
import java.time.Duration

open class SecurityConfig {

    // tag::config[]
    @Bean
    fun generateOneTimeTokenRequestResolver() : ServerGenerateOneTimeTokenRequestResolver {
        return DefaultServerGenerateOneTimeTokenRequestResolver().apply {
            this.setExpiresIn(Duration.ofMinutes(10))
        }
    }
    // end::config[]

}