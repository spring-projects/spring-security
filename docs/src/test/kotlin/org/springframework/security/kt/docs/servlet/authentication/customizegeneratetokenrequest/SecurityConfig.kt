/*
 * Copyright and licensing information for this source code can be found in
 * the NOTICE and LICENSE files distributed with this project.
 */

package org.springframework.security.kt.docs.servlet.authentication.customizegeneratetokenrequest

import org.springframework.context.annotation.Bean
import org.springframework.security.web.authentication.ott.DefaultGenerateOneTimeTokenRequestResolver
import org.springframework.security.web.authentication.ott.GenerateOneTimeTokenRequestResolver
import java.time.Duration

open class SecurityConfig {

    // tag::config[]
    @Bean
    open fun generateRequestResolver() : GenerateOneTimeTokenRequestResolver {
        return DefaultGenerateOneTimeTokenRequestResolver().apply {
            this.setExpiresIn(Duration.ofMinutes(10))
        }
    }
    // end::config[]

}